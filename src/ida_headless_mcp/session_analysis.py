"""Analysis, query, symbolic execution, recovery, and diff tools.

This mixin class is composed into :class:`IDABinarySessionManager`. Methods
access host attributes such as ``self._indices``, ``self._require``,
``self._activate``, ``self._decompile_sync``, ``self._pattern_cache_path``,
``self.decompile``, ``self.diff_binary``, and ``self.diff_function`` -- all
owned by the core class.
"""
from __future__ import annotations

import json
from typing import Any

from .diff import diff_binary_indexes, diff_function_payloads
from .guards import requires
from .lifecycle import BinaryState

__all__ = ["AnalysisMixin"]


class AnalysisMixin:
    """Analysis, query, symbolic execution, recovery, and diff tools."""

    @requires(BinaryState.INDEXED)
    def binary_survey(self, binary_id: str, max_hotspots: int = 10) -> dict[str, Any]:
        """One-call orientation: metadata + attack surface + hotspots + pattern hits."""
        rec = self._require(binary_id)
        index = self._indices[binary_id]

        # Attack surface: dangerous and network-related imports
        dangerous_imports = {
            "memcpy", "memmove", "strcpy", "sprintf", "gets", "strcat",
            "system", "popen", "execve", "free", "malloc", "realloc",
        }
        network_imports = {
            "recv", "send", "accept", "bind", "listen", "connect",
            "recvfrom", "sendto", "wsarecv", "wsasend", "read", "write",
        }

        user_funcs = [e for e in index.entries if not e.is_thunk and not e.is_library]
        all_callees: set[str] = set()
        for e in user_funcs:
            all_callees.update(c.lower() for c in e.callees)

        # Hotspots by complexity
        by_complexity = sorted(user_funcs, key=lambda e: -e.cyclomatic_complexity)[:max_hotspots]

        # Pattern hits: run cached patterns if available
        pattern_hits: dict[str, int] = {}
        all_patterns = [
            "dangerous_function", "format_string", "command_injection",
            "unchecked_length", "signed_size", "toctou", "double_free",
            "use_after_free", "null_deref", "integer_overflow",
        ]
        for ptype in all_patterns:
            cache_path = self._pattern_cache_path(rec.sha256, ptype)
            if cache_path.exists():
                cached = json.loads(cache_path.read_text(encoding='utf-8'))
                pattern_hits[ptype] = cached.get("count", 0)

        return {
            "binary_id": binary_id,
            "overview": {
                "root_filename": rec.root_filename,
                "format": rec.format,
                "arch": rec.arch,
                "bits": rec.bits,
                "total_functions": rec.function_count,
                "functions_user": len(user_funcs),
                "functions_library": rec.function_count - len(user_funcs),
                "mitigations": rec.mitigations,
            },
            "attack_surface": {
                "exported_functions": rec.exports_count,
                "imports_dangerous": sorted(all_callees & dangerous_imports),
                "imports_network": sorted(all_callees & network_imports),
            },
            "hotspots": [
                {
                    "name": e.name,
                    "address": f"0x{e.address:x}",
                    "complexity": e.cyclomatic_complexity,
                    "callees_count": len(e.callees),
                    "callers_count": len(e.callers),
                    "string_refs_count": len(e.string_refs),
                }
                for e in by_complexity
            ],
            "pattern_hits": pattern_hits,
        }

    @requires(BinaryState.ACTIVE)
    def entropy_analysis(self, binary_id: str) -> dict[str, Any]:
        """Compute per-section Shannon entropy for packing/encryption detection."""
        import math

        self._require(binary_id)

        section_entropy: list[dict[str, Any]] = []
        high_entropy_count = 0

        import ida_bytes
        import ida_segment
        import idautils

        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg is None:
                continue
            name = ida_segment.get_segm_name(seg)
            size = seg.size()
            if size == 0:
                continue

            # Sample up to 64KB for entropy calculation
            sample_size = min(size, 65536)
            byte_counts = [0] * 256
            for offset in range(sample_size):
                b = ida_bytes.get_byte(seg.start_ea + offset)
                byte_counts[b] += 1

            entropy = 0.0
            for count in byte_counts:
                if count == 0:
                    continue
                p = count / sample_size
                entropy -= p * math.log2(p)

            is_high = entropy > 7.0
            if is_high:
                high_entropy_count += 1

            section_entropy.append({
                'name': name,
                'start': f'0x{seg.start_ea:x}',
                'size': size,
                'entropy': round(entropy, 3),
                'high_entropy': is_high,
            })

        return {
            "binary_id": binary_id,
            "sections": section_entropy,
            "high_entropy_sections": high_entropy_count,
            "verdict": 'likely_packed' if high_entropy_count >= 2 else (
                'partially_encrypted' if high_entropy_count == 1 else 'normal'
            ),
        }

    @requires(BinaryState.ACTIVE)
    def path_feasibility(
        self,
        binary_id: str,
        source_address: str,
        sink_address: str,
        *,
        timeout_seconds: int = 60,
        max_steps: int = 200000,
    ) -> dict[str, Any]:
        """Use angr symbolic execution to check if a path from source to sink is feasible."""
        import time

        import angr
        import claripy  # noqa: F401 -- used for constraint inspection

        rec = self._require(binary_id)
        source_ea = int(source_address.strip(), 16) if isinstance(source_address, str) else source_address
        sink_ea = int(sink_address.strip(), 16) if isinstance(sink_address, str) else sink_address

        proj = angr.Project(str(rec.path), auto_load_libs=False)
        state = proj.factory.blank_state(addr=source_ea)
        simgr = proj.factory.simulation_manager(state)

        t0 = time.monotonic()
        deadline = t0 + timeout_seconds
        steps_taken = 0
        found = False
        timed_out = False

        try:
            while simgr.active and steps_taken < max_steps:
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                simgr.step()
                steps_taken += 1
                # Check if any state reached the sink
                reached = [s for s in simgr.active if s.addr == sink_ea]
                if reached:
                    found = True
                    break
                # Also check stashes
                simgr.move(from_stash='active', to_stash='found',
                          filter_func=lambda s: s.addr == sink_ea)
                if simgr.found:
                    found = True
                    break
                # Limit active states to prevent explosion
                if len(simgr.active) > 64:
                    simgr.active = simgr.active[:64]
        except (TimeoutError, angr.errors.SimEngineError, Exception) as exc:
            return {
                "binary_id": binary_id,
                "source": f"0x{source_ea:x}",
                "sink": f"0x{sink_ea:x}",
                "feasible": None,
                "verdict": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "steps": steps_taken,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }

        elapsed = round(time.monotonic() - t0, 2)
        constraint_count = 0
        if found:
            winning = simgr.found[0] if simgr.found else reached[0]
            constraint_count = len(winning.solver.constraints)

        return {
            "binary_id": binary_id,
            "source": f"0x{source_ea:x}",
            "sink": f"0x{sink_ea:x}",
            "feasible": found,
            "verdict": "feasible" if found else ("timeout" if timed_out else "infeasible"),
            "steps": steps_taken,
            "elapsed_s": elapsed,
            "constraint_count": constraint_count,
            "active_states_at_end": len(simgr.active),
        }

    @requires(BinaryState.ACTIVE)
    def find_paths(
        self,
        binary_id: str,
        from_address: str,
        to_address: str,
        *,
        avoid_addresses: list[str] | None = None,
        timeout_seconds: int = 60,
        max_paths: int = 3,
    ) -> dict[str, Any]:
        """Use angr exploration to find execution paths between two points."""
        import time

        import angr

        rec = self._require(binary_id)
        from_ea = int(from_address.strip(), 16)
        to_ea = int(to_address.strip(), 16)
        avoid_eas = [int(a.strip(), 16) for a in (avoid_addresses or [])]

        proj = angr.Project(str(rec.path), auto_load_libs=False)
        state = proj.factory.blank_state(addr=from_ea)
        simgr = proj.factory.simulation_manager(state)

        t0 = time.monotonic()
        try:
            simgr.explore(
                find=to_ea,
                avoid=avoid_eas,
                timeout=timeout_seconds,
                num_find=max_paths,
            )
        except (angr.errors.SimEngineError, Exception) as exc:
            return {
                "binary_id": binary_id,
                "from": f"0x{from_ea:x}",
                "to": f"0x{to_ea:x}",
                "paths_found": 0,
                "verdict": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "elapsed_s": round(time.monotonic() - t0, 2),
            }

        elapsed = round(time.monotonic() - t0, 2)
        paths: list[dict[str, Any]] = []
        for found_state in simgr.found[:max_paths]:
            history_addrs = list(found_state.history.bbl_addrs)
            paths.append({
                "block_count": len(history_addrs),
                "blocks": [f"0x{a:x}" for a in history_addrs[:50]],
                "constraint_count": len(found_state.solver.constraints),
                "truncated": len(history_addrs) > 50,
            })

        return {
            "binary_id": binary_id,
            "from": f"0x{from_ea:x}",
            "to": f"0x{to_ea:x}",
            "avoid": [f"0x{a:x}" for a in avoid_eas],
            "paths_found": len(paths),
            "verdict": "found" if paths else ("no_path" if not simgr.active else "exhausted"),
            "paths": paths,
            "elapsed_s": elapsed,
        }

    @requires(BinaryState.ACTIVE)
    def recover_class_hierarchy(self, binary_id: str) -> dict[str, Any]:
        """Recover C++ class hierarchy via .rdata vtable scan + xref analysis.

        Algorithm:
        1. Scan .rdata for vtable-shaped arrays (consecutive function pointers)
        2. For each vtable, find xrefs TO it (constructors that install it)
        3. Read vtable entries to get virtual method list
        No mass decompilation -- uses xrefs and ida_bytes only.
        """
        import ida_bytes
        import ida_funcs
        import ida_name
        import ida_segment
        import idautils

        from .recovery import recover_class_hierarchy

        vtables: list[dict] = []
        constructors: list[dict] = []

        # Step 1: Scan .rdata/.rodata for vtable candidates
        seg = ida_segment.get_first_seg()
        while seg:
            seg_name = ida_segment.get_segm_name(seg) or ""
            if "rdata" in seg_name.lower() or "rodata" in seg_name.lower():
                ea = seg.start_ea
                while ea < seg.end_ea - 16:
                    # Check for consecutive code pointers
                    ptrs: list[str] = []
                    cur = ea
                    while cur < seg.end_ea:
                        val = ida_bytes.get_qword(cur)
                        if val == 0:
                            break
                        fn = ida_funcs.get_func(val)
                        if fn is None:
                            break
                        ptrs.append(f"0x{val:x}")
                        cur += 8
                    if len(ptrs) >= 3:
                        vtables.append({"address": f"0x{ea:x}", "entries": ptrs})
                        # Find constructors via xrefs TO this vtable address
                        for xref in idautils.XrefsTo(ea, 0):
                            ctor_func = ida_funcs.get_func(xref.frm)
                            if ctor_func:
                                constructors.append({
                                    "constructor": ida_name.get_ea_name(ctor_func.start_ea),
                                    "vtable": f"0x{ea:x}",
                                    "xref_from": f"0x{xref.frm:x}",
                                })
                        ea = cur
                    else:
                        ea += 8
            seg = ida_segment.get_next_seg(seg.start_ea)

        idx = self._indices.get(binary_id)
        func_entries: list[dict[str, Any]] = []
        if idx:
            func_entries = [
                {
                    "address": f"0x{e.address:x}",
                    "name": e.name,
                    "callees": list(e.callees),
                }
                for e in idx.entries
            ]
        result = recover_class_hierarchy(
            vtables[:100], func_entries, constructors=constructors,
        )
        result["binary_id"] = binary_id
        result["constructors_found"] = constructors[:50]
        return result

    @requires(BinaryState.INDEXED)
    def diff_binary(self, binary_id_old: str, binary_id_new: str) -> dict[str, Any]:
        """Diff two analyzed binaries structurally by function metadata."""
        self._activate(binary_id_old)
        old_entries = self._indices[binary_id_old].entries
        self._activate(binary_id_new)
        new_entries = self._indices[binary_id_new].entries
        payload = diff_binary_indexes(old_entries, new_entries)
        payload.update({"binary_id_old": binary_id_old, "binary_id_new": binary_id_new})

        return payload

    @requires(BinaryState.INDEXED)
    def diff_function(
        self,
        binary_id_old: str,
        address_or_name_old: str,
        binary_id_new: str,
        address_or_name_new: str,
        max_lines: int = 500,
    ) -> dict[str, Any]:
        """Diff two functions with side-by-side pseudocode and a unified diff."""
        old_payload = self.decompile(binary_id_old, address_or_name_old, max_lines=max_lines)
        new_payload = self.decompile(binary_id_new, address_or_name_new, max_lines=max_lines)
        payload = diff_function_payloads(old_payload, new_payload)
        payload.update({
            "binary_id_old": binary_id_old,
            "binary_id_new": binary_id_new,
        })

        return payload

    @requires(BinaryState.INDEXED)
    def diff_survey(
        self,
        binary_id_old: str,
        binary_id_new: str,
        *,
        max_changed: int = 20,
        include_pseudocode_diff: bool = True,
        max_diff_lines: int = 60,
    ) -> dict[str, Any]:
        """One-call N-day survey: diff summary + per-function diffs + security ranking."""
        binary_diff = self.diff_binary(binary_id_old, binary_id_new)
        changed = binary_diff.get("changed", [])[:max_changed]

        enriched: list[dict[str, Any]] = []
        for entry in changed:
            item: dict[str, Any] = {
                "name_old": entry["name_old"],
                "name_new": entry["name_new"],
                "security_rank": entry.get("security_rank", 0),
                "similarity": entry["similarity"],
                "size_delta": entry["size_delta"],
                "complexity_delta": entry["complexity_delta"],
                "callees_added": entry["callees_added"],
                "callees_removed": entry["callees_removed"],
            }
            if include_pseudocode_diff:
                try:
                    fn_diff = self.diff_function(
                        binary_id_old, entry["address_old"],
                        binary_id_new, entry["address_new"],
                        max_lines=max_diff_lines,
                    )
                    item["summary_signal"] = fn_diff.get("summary_signal", "unknown")
                    item["diff_preview"] = fn_diff.get("diff_unified", "")[:2000]
                except (ValueError, RuntimeError):
                    item["summary_signal"] = "decompile_failed"
                    item["diff_preview"] = None
            enriched.append(item)

        return {
            "binary_id_old": binary_id_old,
            "binary_id_new": binary_id_new,
            "summary": binary_diff["summary"],
            "added": binary_diff.get("added", []),
            "removed": binary_diff.get("removed", []),
            "changed": enriched,
        }
