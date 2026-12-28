from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import Settings
from .function_index import FunctionIndex
from .guards import requires
from .lifecycle import BinaryState, LifecycleManager
from .session_analysis import AnalysisMixin
from .session_detection import DetectionMixin
from .unsupported import unsupported_tool_response

__all__ = ["BinaryRecord", "BinarySessionManager"]

# Shown when call-graph enrichment was skipped or incomplete. Empty
# callers/callees then mean "not analyzed", not "none".
_NOT_ENRICHED_NOTE = (
    "Call-graph enrichment is unavailable for this index. Empty callers/callees "
    "mean 'not analyzed', not 'none'. Rebuild the index with enrichment enabled; "
    "if the function-count ceiling skipped it, raise REVERSER_BELT_INDEX_ENRICH_MAX."
)


@dataclass(slots=True)
class BinaryRecord:
    binary_id: str
    path: Path
    sha256: str
    size_bytes: int
    format: str
    arch: str
    bits: int
    entry_points: list[str]
    function_count: int
    segment_count: int
    imports_count: int
    exports_count: int
    strings_count: int
    mitigations: dict[str, Any]
    sections: list[dict[str, Any]]
    active: bool = False
    root_filename: str = ""
    analysis_ready: bool = True


@dataclass(slots=True)
class _CacheEntry:
    address: str
    name: str
    pseudocode: str
    line_count: int
    size: int
    truncated: bool


class BinarySessionManager(AnalysisMixin, DetectionMixin):
    """Logical multi-binary manager over the per-binary worker backend.

    Each binary is analysed by a dedicated worker subprocess that decompiles it
    with kuna and writes the results to the shared filesystem cache. We emulate
    multi-binary sessions by keeping a registry of known binaries and reading
    the requested binary's cache on demand. The current active binary remains
    hot until another binary is requested.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._records: dict[str, BinaryRecord] = {}
        self._active_binary_id: str | None = None
        self._indices: dict[str, FunctionIndex] = {}
        self._manifest_path = self.settings.cache_dir / "manifest.json"
        self._lifecycle = LifecycleManager(settings.cache_dir)
        # Recover any binaries from prior sessions instantly
        for lc in self._lifecycle.recover_all():
            if lc.binary_id not in self._records:
                self._records[lc.binary_id] = self._record_from_lifecycle(lc)

    def open_binary(self, path: str) -> BinaryRecord:
        """Register a binary for analysis. Returns INSTANTLY (<100ms).

        The actual decompilation runs in a background worker subprocess.
        Tools that need the worker cache (decompile, list_functions) return
        {"status": "pending"} until the cache is ready (warm reads are instant,
        cold analysis takes 25-60s). Tools that read the PE directly (checksec,
        entropy) work immediately.
        """
        target = Path(path).resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Binary not found: {target}")
        max_bytes = self.settings.max_binary_size_mb * 1024 * 1024
        size_bytes = target.stat().st_size
        if size_bytes > max_bytes:
            raise ValueError(
                f"Binary too large: {size_bytes} bytes exceeds {self.settings.max_binary_size_mb} MB soft limit"
            )

        sha256 = _sha256_file(target)
        binary_id = f"b_{sha256[:12]}"
        if binary_id in self._records:
            return self._records[binary_id]

        # Register + spawn background analysis (instant)
        lc = self._lifecycle.register(binary_id, sha256, target, size_bytes)
        record = self._record_from_lifecycle(lc)
        self._records[binary_id] = record
        return record

    def _record_from_lifecycle(self, lc: Any) -> BinaryRecord:
        """Build a BinaryRecord from lifecycle state + PE header."""
        target = Path(lc.original_path)
        is_pe = target.suffix.lower() in {'.exe', '.dll', '.sys'}
        mitigations = _pe_mitigations(target) if is_pe and target.exists() else {'type': 'unknown'}
        return BinaryRecord(
            binary_id=lc.binary_id,
            path=target,
            sha256=lc.sha256,
            size_bytes=lc.size_bytes,
            format=('Portable executable for AMD64 (PE)' if is_pe else 'unknown'),
            arch='metapc',
            bits=64,
            entry_points=[],
            function_count=lc.function_count,
            segment_count=0,
            imports_count=0,
            exports_count=0,
            strings_count=0,
            mitigations=mitigations,
            sections=[],
            active=lc.state >= BinaryState.ACTIVE,
            root_filename=lc.root_filename,
            analysis_ready=lc.state >= BinaryState.ACTIVE,
        )

    def close_binary(self, binary_id: str, save: bool = False) -> dict[str, Any]:
        """Remove a binary from the registry.

        The kuna backend holds no persistent in-process database, so closing a
        binary is purely a registry and cache-index eviction.
        """
        if self._active_binary_id == binary_id:
            self._active_binary_id = None
        del self._records[binary_id]
        self._indices.pop(binary_id, None)
        return {"binary_id": binary_id, "closed": True}

    def list_binaries(self) -> list[dict[str, Any]]:
        """Return a metadata summary for every registered binary."""
        result = []
        for rec in self._records.values():
            lc = self._lifecycle.get(rec.binary_id)
            state = lc.state.name if lc else 'UNKNOWN'
            result.append({
                'binary_id': rec.binary_id,
                'path': str(rec.path),
                'format': rec.format,
                'size_bytes': rec.size_bytes,
                'state': state,
                'analysis_ready': rec.analysis_ready,
                'function_count': rec.function_count,
            })
        return result

    def binary_metadata(self, binary_id: str) -> dict[str, Any]:
        """Return full metadata record for a single binary."""
        rec = self._require(binary_id)
        lc = self._lifecycle.get(binary_id)
        state = lc.state.name if lc else 'UNKNOWN'
        return {
            'binary_id': rec.binary_id,
            'path': str(rec.path),
            'sha256': rec.sha256,
            'size_bytes': rec.size_bytes,
            'format': rec.format,
            'arch': rec.arch,
            'bits': rec.bits,
            'root_filename': rec.root_filename,
            'state': state,
            'analysis_ready': rec.analysis_ready,
            'function_count': rec.function_count,
            'segment_count': rec.segment_count,
            'imports_count': rec.imports_count,
            'exports_count': rec.exports_count,
            'strings_count': rec.strings_count,
            'mitigations': rec.mitigations,
            'active': rec.binary_id == self._active_binary_id,
        }

    def poll_analysis(self, binary_id: str) -> dict[str, Any]:
        """Check analysis progress.

        Returns:
            Current lifecycle state. One of:

            * ``REGISTERED`` -- binary known, background analysis not yet started
            * ``ANALYZING`` -- worker running in background (wait)
            * ``READY`` -- cache exists, tools respond in <1s
            * ``ACTIVE`` -- worker has the binary loaded
            * ``INDEXED`` -- function index built, all tools available
        """
        lc = self._lifecycle.get(binary_id)
        if lc is None:
            raise KeyError(f'Unknown binary_id: {binary_id}')
        # Reconcile with filesystem reality
        old_state = lc.state
        self._lifecycle.poll_analysis(binary_id)
        return {
            'binary_id': binary_id,
            'state': lc.state.name,
            'previous_state': old_state.name,
            'analysis_ready': lc.state >= BinaryState.READY,
            'ida_active': lc.state >= BinaryState.ACTIVE,
            'index_ready': lc.state >= BinaryState.INDEXED,
            'function_count': lc.function_count,
            'error': lc.error,
        }

    @requires(BinaryState.INDEXED)
    def list_functions(
        self,
        binary_id: str,
        offset: int = 0,
        limit: int = 100,
        filter_text: str = "",
        order_by: str = "name",
        min_size_bytes: int = 0,
        min_complexity: int = 0,
        exclude_thunks: bool = False,
        exclude_libraries: bool = False,
    ) -> dict[str, Any]:
        """List functions from the cached index with optional filtering and pagination."""
        self._activate(binary_id)
        self._ensure_indexed(binary_id)
        index = self._indices[binary_id]
        result = index.query(
            name_pattern=filter_text,
            min_size_bytes=min_size_bytes,
            min_complexity=min_complexity,
            exclude_thunks=exclude_thunks,
            exclude_libraries=exclude_libraries,
            order_by=order_by,
            offset=offset,
            limit=limit,
        )

        return result

    def decompile(self, binary_id: str, address_or_name: str, max_lines: int = 500) -> dict[str, Any]:
        """Decompile a function. Returns cached result or queues for background decompilation.

        NEVER blocks on the decompiler. If the result isn't cached, it queues the
        request to the background decompile worker and returns status=pending.
        The consumer retries until the result appears in cache.
        """
        rec = self._require(binary_id)
        cache_file = self._cache_file(rec.sha256, address_or_name)
        if cache_file.exists():
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            cached["cache_hit"] = True
            cached["binary_id"] = binary_id
            cached["status"] = "ready"
            return cached

        # Not cached -- queue for background decompilation
        self._queue_decompile(rec.sha256, address_or_name)
        return {
            "binary_id": binary_id,
            "address": address_or_name,
            "status": "pending",
            "message": "Decompilation queued. Retry this call -- result will appear in cache.",
        }

    def _decompile_sync(self, binary_id: str, address_or_name: str, max_lines: int = 500) -> dict[str, Any]:
        """Return a decompiled function from cache, falling back to a one-shot kuna call.

        Used internally by tools that need pseudocode in-process (batch_decompile).
        The kuna decompiler runs as a stateless subprocess, so a cache miss is
        resolved by invoking kuna directly on the binary rather than opening a
        persistent database.
        """
        rec = self._require(binary_id)
        cache_file = self._cache_file(rec.sha256, address_or_name)
        if cache_file.exists():
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            cached["cache_hit"] = True
            return cached

        from .kuna_backend import KunaCLI

        name = address_or_name
        size_bytes = 0
        index = self._indices.get(binary_id)
        if index is not None:
            key = address_or_name.strip().lower()
            for entry in index.entries:
                if entry.name.lower() == key or f"0x{entry.address:x}" == key:
                    name = entry.name
                    size_bytes = entry.size_bytes
                    break

        pseudocode = KunaCLI().decompile_function(str(rec.path), address_or_name)
        lines = pseudocode.splitlines()
        truncated = len(lines) > max_lines
        if truncated:
            lines = lines[:max_lines]

        result = {
            "binary_id": binary_id,
            "address": address_or_name,
            "name": name,
            "size_bytes": size_bytes,
            "pseudocode": "\n".join(lines),
            "line_count": len(lines),
            "truncated": truncated,
            "cache_hit": False,
            "status": "ready",
        }
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    def _queue_decompile(self, sha256: str, address_or_name: str) -> None:
        """Append a decompile request to the background worker queue."""
        queue_path = self.settings.cache_dir / sha256 / "decompile_queue.jsonl"
        queue_path.parent.mkdir(parents=True, exist_ok=True)
        entry = json.dumps({"address": address_or_name})
        with queue_path.open("a", encoding="utf-8") as fh:
            fh.write(entry + "\n")

    @requires(BinaryState.INDEXED)
    def xrefs_to(self, binary_id: str, address_or_name: str) -> dict[str, Any]:
        """Return function-level incoming cross-references (callers) for a function.

        Resolves the target function from the cached function index and reports
        each caller as a name/address pair with kind ``call``. Instruction- or
        data-level xrefs are not covered here; this is the function-level view
        derived from the kuna-backed call graph.
        """
        rec = self._require(binary_id)
        entry = self._resolve_index_entry(binary_id, address_or_name)
        if entry is None:
            return {
                "binary_id": binary_id,
                "status": "error",
                "message": f"Function not found: {address_or_name}",
            }
        index = self._indices[binary_id]
        by_key: dict[str, Any] = {}
        by_addr: dict[int, Any] = {}
        for e in index.entries:
            by_key[e.name.lower()] = e
            by_addr[int(e.address)] = e

        # Persisted callers from the miasm enrichment pass.
        caller_names: set[str] = set(entry.callers)

        # Direct byte-scan sweep of .text for E8/E9 rel32 landing exactly on
        # the target VA. Surfaces callers even for indices that were built
        # inventory-only or whose per-function edge extraction skipped a
        # caller (data-mixed-into-code, oversized function, etc.).
        try:
            from .call_edges import sweep_callers
            inventory = [{"address": e.address, "name": e.name} for e in index.entries]
            for caller_va in sweep_callers(rec.path, int(entry.address), inventory):
                ce = by_addr.get(caller_va)
                if ce is not None and ce.name != entry.name:
                    caller_names.add(ce.name)
        except Exception:
            pass

        xrefs = [
            {
                "name": c,
                "address": (
                    f"0x{by_key[c.lower()].address:x}" if c.lower() in by_key else ""
                ),
                "kind": "call",
            }
            for c in sorted(caller_names)
        ]
        enriched_now = index.enriched or bool(xrefs)
        result = {
            "binary_id": binary_id,
            "status": "ready",
            "target": entry.name,
            "target_address": f"0x{entry.address:x}",
            "direction": "to",
            "count": len(xrefs),
            "xrefs": xrefs,
            "enriched": enriched_now,
        }
        if not enriched_now:
            result["note"] = _NOT_ENRICHED_NOTE
        return result

    @requires(BinaryState.INDEXED)
    def xrefs_from(self, binary_id: str, address_or_name: str) -> dict[str, Any]:
        """Return function-level outgoing cross-references (callees) for a function.

        Resolves the target function from the cached function index and reports
        each callee as a name/address pair with kind ``call``. Instruction- or
        data-level xrefs are not covered here; this is the function-level view
        derived from the kuna-backed call graph.
        """
        self._require(binary_id)
        entry = self._resolve_index_entry(binary_id, address_or_name)
        if entry is None:
            return {
                "binary_id": binary_id,
                "status": "error",
                "message": f"Function not found: {address_or_name}",
            }
        index = self._indices[binary_id]
        by_key: dict[str, Any] = {}
        for e in index.entries:
            by_key[e.name.lower()] = e
        xrefs = [
            {
                "name": c,
                "address": (
                    f"0x{by_key[c.lower()].address:x}" if c.lower() in by_key else ""
                ),
                "kind": "call",
            }
            for c in entry.callees
        ]
        result = {
            "binary_id": binary_id,
            "status": "ready",
            "target": entry.name,
            "target_address": f"0x{entry.address:x}",
            "direction": "from",
            "count": len(xrefs),
            "xrefs": xrefs,
            "enriched": index.enriched,
        }
        if not index.enriched:
            result["note"] = _NOT_ENRICHED_NOTE
        return result

    def _resolve_index_entry(self, binary_id: str, address_or_name: str) -> Any:
        """Resolve a function reference to a FunctionIndexEntry, or None."""
        index = self._indices.get(binary_id)
        if index is None:
            return None
        by_key: dict[str, Any] = {}
        for entry in index.entries:
            by_key[entry.name.lower()] = entry
            by_key[f"0x{entry.address:x}"] = entry
        key = address_or_name.strip().lower()
        hit = by_key.get(key)
        if hit is not None:
            return hit
        for name, entry in by_key.items():
            if key in name:
                return entry
        return None

    @requires(None)
    def imports(self, binary_id: str) -> dict[str, Any]:
        """List all imported symbols grouped by library module."""
        rec = self._require(binary_id)
        from .lief_backend import LiefBackend

        try:
            lief_imports = LiefBackend.get_imports(rec.path)
        except Exception as exc:
            return {"binary_id": binary_id, "total": 0, "imports": [], "error": str(exc)}

        results = []
        for imp in lief_imports:
            results.append(
                {
                    "address": f"0x{imp['address']:x}",
                    "name": imp["name"],
                    "ordinal": imp["ordinal"],
                    "library": imp["dll"],
                }
            )
        return {"binary_id": binary_id, "total": len(results), "imports": results}

    @requires(None)
    def exports(self, binary_id: str) -> dict[str, Any]:
        """List all exported symbols for the binary."""
        rec = self._require(binary_id)
        from .lief_backend import LiefBackend

        try:
            lief_exports = LiefBackend.get_exports(rec.path)
        except Exception as exc:
            return {"binary_id": binary_id, "total": 0, "exports": [], "error": str(exc)}

        results = [
            {
                "address": f"0x{exp['address']:x}",
                "name": exp["name"],
                "ordinal": exp["ordinal"],
            }
            for exp in lief_exports
        ]
        return {"binary_id": binary_id, "total": len(results), "exports": results}

    @requires(BinaryState.ACTIVE)
    def segments(self, binary_id: str) -> dict[str, Any]:
        """Return segment table with names, ranges, and permissions."""
        rec = self._require(binary_id)
        return {"binary_id": binary_id, "total": len(rec.sections), "segments": rec.sections}

    @requires(BinaryState.ACTIVE)
    def checksec(self, binary_id: str) -> dict[str, Any]:
        """Return PE mitigation flags (NX, ASLR, stack canary, etc.)."""
        rec = self._require(binary_id)
        return {"binary_id": binary_id, **rec.mitigations}

    @requires(None)
    def stack_frame(self, binary_id: str, address_or_name: str) -> dict[str, Any]:
        """Return stack frame sizing and locals layout for a function.

        Stack frame layout is derived from stack-variable analysis,
        which the kuna backend does not expose, so this tool reports an
        unsupported status.
        """
        self._require(binary_id)
        return unsupported_tool_response(
            "stack_frame",
            "Requires stack-frame layout analysis; not available with "
            "kuna backend",
        )

    @requires(BinaryState.INDEXED)
    def call_graph(
        self,
        binary_id: str,
        address_or_name: str,
        depth: int = 2,
        direction: str = "both",
    ) -> dict[str, Any]:
        """Build a bounded call graph rooted at a function using the cached index.

        Edges come from the function index caller/callee relationships built by
        the kuna backend, so no decompiler database is opened.
        """
        index = self._indices[binary_id]
        by_key: dict[str, Any] = {}
        for entry in index.entries:
            by_key[entry.name.lower()] = entry
            by_key[f"0x{entry.address:x}"] = entry

        key = address_or_name.strip().lower()
        root = by_key.get(key)
        if root is None:
            for name, entry in by_key.items():
                if key in name:
                    root = entry
                    break
        if root is None:
            raise ValueError(f"No function at {address_or_name!r}")

        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str, str]] = set()

        def add_node(entry: Any) -> None:
            """Add a function node to the graph dict if not already present."""
            addr = f"0x{entry.address:x}"
            if addr not in nodes:
                nodes[addr] = {
                    "address": addr,
                    "name": entry.name,
                    "size_bytes": entry.size_bytes,
                }

        def add_edge(frm: str, to: str, edge_direction: str) -> None:
            """Add a deduplicated directed edge."""
            edge_key = (frm, to, edge_direction)
            if edge_key in seen_edges:
                return
            seen_edges.add(edge_key)
            edges.append({"from": frm, "to": to, "direction": edge_direction})

        def walk(entry: Any, current_depth: int, which: str) -> None:
            """Recursively collect caller or callee edges up to the depth limit."""
            add_node(entry)
            if current_depth >= depth:
                return
            neighbors = entry.callees if which == "callee" else entry.callers
            for neighbor in neighbors:
                nb_entry = by_key.get(neighbor.lower())
                if nb_entry is None or nb_entry.address == entry.address:
                    continue
                add_node(nb_entry)
                if which == "callee":
                    add_edge(f"0x{entry.address:x}", f"0x{nb_entry.address:x}", "callee")
                else:
                    add_edge(f"0x{nb_entry.address:x}", f"0x{entry.address:x}", "caller")
                walk(nb_entry, current_depth + 1, which)

        if direction in ("callees", "both"):
            walk(root, 0, "callee")
        if direction in ("callers", "both"):
            walk(root, 0, "caller")

        result = {
            "binary_id": binary_id,
            "root": f"0x{root.address:x}",
            "direction": direction,
            "depth": depth,
            "nodes": list(nodes.values()),
            "edges": edges,
            "enriched": index.enriched,
        }
        if not index.enriched:
            result["note"] = _NOT_ENRICHED_NOTE
        return result

    @requires(BinaryState.INDEXED)
    def batch_decompile(
        self,
        binary_id: str,
        *,
        name_pattern: str = "",
        callers_of: list[str] | None = None,
        called_by: list[str] | None = None,
        min_size_bytes: int = 0,
        max_size_bytes: int | None = None,
        min_complexity: int = 0,
        max_complexity: int | None = None,
        has_string_ref_matching: str = "",
        exclude_thunks: bool = True,
        exclude_libraries: bool = True,
        order_by: str = "complexity_desc",
        offset: int = 0,
        limit: int = 20,
        max_lines: int = 250,
    ) -> dict[str, Any]:
        """Decompile multiple functions selected by structured filters."""
        result = self._indices[binary_id].query(
            name_pattern=name_pattern,
            callers_of=callers_of,
            called_by=called_by,
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
            min_complexity=min_complexity,
            max_complexity=max_complexity,
            has_string_ref_matching=has_string_ref_matching,
            exclude_thunks=exclude_thunks,
            exclude_libraries=exclude_libraries,
            order_by=order_by,
            offset=offset,
            limit=limit,
        )
        decompiled = [
            self._decompile_sync(binary_id, item["address"], max_lines=max_lines)
            for item in result["functions"]
        ]
        payload = {
            "binary_id": binary_id,
            "total_matched": result["total"],
            "returned": len(decompiled),
            "dropped": max(0, result["total"] - offset - len(decompiled)),
            "drop_reason": "max_results" if result["total"] > offset + len(decompiled) else None,
            "results": decompiled,
        }

        return payload


    @requires(None)
    def patch_assemble(self, binary_id: str, address: str, assembly: str) -> dict:
        """Assemble instructions and patch at address.

        Assembling instruction text to machine code depends on an
        assembler, which the kuna backend does not expose, so this tool
        reports an unsupported status.
        """
        self._require(binary_id)
        return unsupported_tool_response(
            "patch_assemble",
            "Requires an assembler; not available with kuna backend",
        )

    @requires(BinaryState.INDEXED)
    def call_chain(
        self,
        binary_id: str,
        target_function: str,
        *,
        depth: int = 5,
        direction: str = "callers",
    ) -> dict[str, Any]:
        """Walk caller/callee chains from a target function to a given depth.

        Returns the full call tree reaching (or reachable from) the target.
        Uses the function index -- no decompilation needed.
        """
        index = self._indices[binary_id]

        # Build lookup maps
        by_name: dict[str, Any] = {}
        for e in index.entries:
            by_name[e.name.lower()] = e
            by_name[f"0x{e.address:x}"] = e

        target_key = target_function.strip().lower()
        root = by_name.get(target_key)
        if root is None:
            # Try partial match
            for name, entry in by_name.items():
                if target_key in name:
                    root = entry
                    break
        if root is None:
            raise ValueError(f"Function not found: {target_function!r}")

        # BFS walk
        visited: set[str] = set()
        layers: list[list[dict[str, Any]]] = []
        current_names = [root.name]
        visited.add(root.name.lower())

        for d in range(depth):
            next_names: list[str] = []
            layer: list[dict[str, Any]] = []
            for name in current_names:
                entry = by_name.get(name.lower())
                if entry is None:
                    continue
                neighbors = entry.callers if direction == "callers" else entry.callees
                for nb in neighbors:
                    if nb.lower() in visited:
                        continue
                    visited.add(nb.lower())
                    nb_entry = by_name.get(nb.lower())
                    layer.append({
                        "name": nb,
                        "address": f"0x{nb_entry.address:x}" if nb_entry else None,
                        "depth": d + 1,
                        "reached_from": name,
                    })
                    next_names.append(nb)
            if not layer:
                break
            layers.append(layer)
            current_names = next_names

        all_nodes = [item for layer in layers for item in layer]
        result = {
            "binary_id": binary_id,
            "target": root.name,
            "target_address": f"0x{root.address:x}",
            "direction": direction,
            "depth_searched": len(layers),
            "nodes_found": len(all_nodes),
            "chain": all_nodes,
            "enriched": index.enriched,
        }
        if not index.enriched:
            result["note"] = _NOT_ENRICHED_NOTE
        return result

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _require(self, binary_id: str) -> BinaryRecord:
        try:
            return self._records[binary_id]
        except KeyError as exc:
            raise KeyError(f"Unknown binary_id: {binary_id}") from exc

    def _activate(self, binary_id: str) -> None:
        """Load the binary's cached function index and mark the record active.

        The kuna backend has no persistent in-process database. "Activation"
        loads the on-disk index built by the cache generator and marks the
        record active; no decompiler process is spawned.
        """
        rec = self._require(binary_id)
        lc = self._lifecycle.get(binary_id)
        if lc is None:
            raise KeyError(f"No lifecycle for binary_id: {binary_id}")

        # Already active?
        if self._active_binary_id == binary_id and rec.analysis_ready:
            return

        self._lifecycle._reconcile(lc)
        if lc.state < BinaryState.READY:
            raise RuntimeError(
                f"Binary {binary_id} is still in state {lc.state.name}. "
                f"Use poll_analysis to check progress. "
                f"The cache generator is still building the index."
            )

        if self._active_binary_id and self._active_binary_id in self._records:
            self._records[self._active_binary_id].active = False

        # Load cached index if available
        index_path = self._index_cache_path(rec.sha256)
        if index_path.exists() and binary_id not in self._indices:
            self._indices[binary_id] = FunctionIndex.load(index_path)
        if binary_id in self._indices:
            rec.function_count = len(self._indices[binary_id].entries)

        rec.active = True
        rec.analysis_ready = True
        self._active_binary_id = binary_id

        if lc.state < BinaryState.ACTIVE:
            lc.state = BinaryState.ACTIVE
            lc.function_count = rec.function_count
            self._lifecycle._save(lc)

    def _ensure_indexed(self, binary_id: str) -> None:
        """Ensure the cached function index is loaded for this binary."""
        if binary_id in self._indices:
            return
        rec = self._require(binary_id)
        self._indices[binary_id] = self._load_or_build_index(rec.sha256)


    def _cache_file(self, sha256: str, address_or_name: str) -> Path:
        safe = address_or_name.replace("/", "_").replace("\\", "_").replace(":", "_")
        return self.settings.cache_dir / sha256 / "decompile" / f"{safe}.json"

    def _index_cache_path(self, sha256: str) -> Path:
        return self.settings.cache_dir / sha256 / "index.json"


    def _pattern_cache_path(self, sha256: str, pattern_type: str) -> Path:
        return self.settings.cache_dir / sha256 / "patterns" / f"{pattern_type}_v1.json"

    def _load_or_build_index(self, sha256: str) -> FunctionIndex:
        index_path = self._index_cache_path(sha256)
        if index_path.exists():
            return FunctionIndex.load(index_path)
        raise RuntimeError(
            f"No function index at {index_path}. The cache generator has not "
            f"finished building it yet; poll_analysis to check progress."
        )


    def evict_lru(self, keep_n: int = 50) -> list[str]:
        """Remove cache for least-recently-used binaries beyond ``keep_n``.

        Returns:
            List of evicted SHA256 prefixes.
        """
        import shutil

        if not self._manifest_path.exists():
            return []
        manifest: dict[str, Any] = json.loads(self._manifest_path.read_text(encoding='utf-8'))
        by_time = sorted(manifest.items(), key=lambda kv: kv[1].get('last_accessed', 0))
        evicted: list[str] = []
        for sha, _meta in by_time[:-keep_n] if len(by_time) > keep_n else []:
            target = self.settings.cache_dir / sha
            if target.is_dir():
                shutil.rmtree(target, ignore_errors=True)
            del manifest[sha]
            evicted.append(sha)
        if evicted:
            self._manifest_path.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
        return evicted


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _pe_mitigations(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if data[:2] != b"MZ":
        return {"type": "not_pe"}
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off+4] != b"PE\0\0":
        return {"type": "bad_pe"}
    opt_off = pe_off + 4 + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    dll_off = opt_off + (70 if magic == 0x20B else 66)
    dll_chars = struct.unpack_from("<H", data, dll_off)[0]
    image_dllcharacteristics_dynamic_base = 0x0040
    image_dllcharacteristics_nx_compat = 0x0100
    image_dllcharacteristics_guard_cf = 0x4000
    return {
        "type": "pe",
        "aslr_pie": bool(dll_chars & image_dllcharacteristics_dynamic_base),
        "nx": bool(dll_chars & image_dllcharacteristics_nx_compat),
        "cfg": bool(dll_chars & image_dllcharacteristics_guard_cf),
        "raw_dll_characteristics": hex(dll_chars),
    }

