"""angr-backed analyses for the tools the kuna backend cannot serve.

The kuna decompiler exposes no Hex-Rays microcode / CTree, so seven tools
historically returned an ``unsupported`` envelope. This module implements
them for real on top of angr (already a backend dependency; see
``session_analysis.py``):

* ``value_ranges``              -- ReachingDefinitions, concrete value sets per register
* ``def_use``                   -- ReachingDefinitions def -> use chains
* ``interprocedural_taint``     -- backward arg-register trace across call sites
* ``constrained_reachability``  -- symbolic explore seeded with value-range constraints
* ``query_ctree``              -- query the decompiled C for call expressions
* ``hexrays_warnings``         -- angr decompiler diagnostics
* ``detect_protocol_state_machine`` -- CFG/RDA state-variable heuristic

Every function takes a concrete on-disk binary path plus the resolved
function VA and returns a JSON-serializable dict with ``status`` set to
``ready`` or ``error`` -- never an ``unsupported`` envelope. All heavy
work is bounded (CFG per call, capped iteration) and wrapped so an angr
fault degrades to a structured error rather than raising.
"""
from __future__ import annotations

import re
import time
from typing import Any

__all__ = [
    "constrained_reachability",
    "def_use",
    "detect_protocol_state_machine",
    "hexrays_warnings",
    "interprocedural_taint",
    "query_ctree",
    "value_ranges",
]

# Microsoft x64 integer argument registers, in order. where.exe and the
# Windows PE targets this backend sees all use the MS x64 ABI.
_MSX64_ARG_REGS = ("rcx", "rdx", "r8", "r9")
_MAX_FUNCS_WALK = 4000


def _project(path: str):  # noqa: ANN202 -- angr types are internal
    import angr

    return angr.Project(str(path), auto_load_libs=False)


def _cfg_and_func(proj, va: int):  # noqa: ANN001,ANN202
    cfg = proj.analyses.CFGFast(normalize=True)
    func = cfg.functions.get(va)
    if func is None:
        # get() on a FunctionManager keys by addr; fall back to search.
        for f in cfg.functions.values():
            if f.addr == va:
                func = f
                break
    return cfg, func


def _reg_name(proj, offset: int, size: int) -> str:  # noqa: ANN001
    try:
        name = proj.arch.translate_register_name(offset, size)
    except (KeyError, TypeError, ValueError):
        name = f"reg_{offset}"
    return name or f"reg_{offset}"


def _concrete_ints(multivalues) -> tuple[list[int], bool]:  # noqa: ANN001
    """Return (sorted concrete ints, saw_symbolic) from a MultiValues."""
    out: set[int] = set()
    symbolic = False
    if multivalues is None:
        return [], False
    items = multivalues.items() if hasattr(multivalues, "items") else []
    for _off, vals in items:
        for v in vals:
            try:
                if v.concrete:
                    out.add(int(v.concrete_value))
                else:
                    symbolic = True
            except (AttributeError, TypeError):
                symbolic = True
    return sorted(out), symbolic


def _err(func_va: int, exc: Exception) -> dict[str, Any]:
    return {
        "status": "error",
        "function": f"0x{func_va:x}",
        "error": f"{type(exc).__name__}: {exc}",
    }


def _no_func(func_va: int) -> dict[str, Any]:
    return {
        "status": "error",
        "function": f"0x{func_va:x}",
        "error": f"angr CFG did not recover a function at 0x{func_va:x}",
    }


# --------------------------------------------------------------------------
# value_ranges
# --------------------------------------------------------------------------
def value_ranges(path: str, va: int) -> dict[str, Any]:
    """Concrete value sets per register from reaching-definitions."""
    try:
        proj = _project(path)
        cfg, func = _cfg_and_func(proj, va)
        if func is None:
            return _no_func(va)
        rda = proj.analyses.ReachingDefinitions(subject=func, observe_all=True)
        reg_atoms: dict[tuple[int, int], Any] = {}
        for d in rda.all_definitions:
            atom = d.atom
            if atom.__class__.__name__ == "Register":
                reg_atoms[(atom.reg_offset, atom.size)] = atom
        observations = list(rda.model.observed_results.values())
        ranges: list[dict[str, Any]] = []
        for (off, size), atom in reg_atoms.items():
            seen: set[int] = set()
            symbolic = False
            for ld in observations:
                try:
                    mv = ld.get_values(atom)
                except (KeyError, TypeError):
                    continue
                vals, sym = _concrete_ints(mv)
                seen.update(vals)
                symbolic = symbolic or sym
            ordered = sorted(seen)
            entry: dict[str, Any] = {
                "register": _reg_name(proj, off, size),
                "concrete_values": [f"0x{v:x}" for v in ordered[:32]],
                "distinct_concrete": len(ordered),
                "has_symbolic": symbolic,
            }
            if ordered:
                entry["min"] = f"0x{ordered[0]:x}"
                entry["max"] = f"0x{ordered[-1]:x}"
                entry["bounded"] = not symbolic
            ranges.append(entry)
        ranges.sort(key=lambda r: r["register"])
        return {
            "status": "ready",
            "function": f"0x{va:x}",
            "engine": "angr.ReachingDefinitions",
            "register_count": len(ranges),
            "ranges": ranges,
        }
    except Exception as exc:  # noqa: BLE001 -- angr faults degrade to error
        return _err(va, exc)


# --------------------------------------------------------------------------
# def_use
# --------------------------------------------------------------------------
def def_use(
    path: str, va: int, target_callee: str = "", max_instructions: int = 200,
) -> dict[str, Any]:
    """Def -> use chains from reaching-definitions, optionally callee-scoped."""
    try:
        proj = _project(path)
        cfg, func = _cfg_and_func(proj, va)
        if func is None:
            return _no_func(va)
        rda = proj.analyses.ReachingDefinitions(subject=func, observe_all=True)

        callee_sites: set[int] = set()
        if target_callee:
            callee_addr = _resolve_callee_addr(cfg, target_callee)
            for site in func.get_call_sites():
                try:
                    tgt = func.get_call_target(site)
                except (KeyError, TypeError, ValueError):
                    tgt = None
                if callee_addr is not None and tgt == callee_addr:
                    callee_sites.add(site)

        chains: list[dict[str, Any]] = []
        for d in rda.all_definitions:
            if len(chains) >= max_instructions:
                break
            atom = d.atom
            try:
                uses = list(rda.all_uses.get_uses(d))
            except (KeyError, TypeError):
                uses = []
            if not uses:
                continue
            use_addrs = sorted({u.ins_addr for u in uses if u.ins_addr is not None})
            if callee_sites:
                blocks = {_block_addr_of(func, a) for a in use_addrs}
                if not (blocks & callee_sites):
                    continue
            chains.append({
                "def_atom": _atom_str(proj, atom),
                "def_addr": f"0x{d.codeloc.ins_addr:x}" if d.codeloc.ins_addr else None,
                "use_addrs": [f"0x{a:x}" for a in use_addrs[:16]],
                "use_count": len(use_addrs),
            })
        truncated = len(chains) >= max_instructions
        return {
            "status": "ready",
            "function": f"0x{va:x}",
            "engine": "angr.ReachingDefinitions",
            "target_callee": target_callee or None,
            "chain_count": len(chains),
            "truncated": truncated,
            "chains": chains,
        }
    except Exception as exc:  # noqa: BLE001
        return _err(va, exc)


def _atom_str(proj, atom) -> str:  # noqa: ANN001
    cls = atom.__class__.__name__
    if cls == "Register":
        return _reg_name(proj, atom.reg_offset, atom.size)
    if cls == "MemoryLocation":
        return f"mem[{atom.addr}]"
    return repr(atom)[:60]


def _block_addr_of(func, ins_addr: int) -> int:  # noqa: ANN001
    best = ins_addr
    for b in func.blocks:
        if b.addr <= ins_addr < b.addr + b.size:
            return b.addr
    return best


def _resolve_callee_addr(cfg, name: str):  # noqa: ANN001,ANN202
    if name.lower().startswith("0x"):
        try:
            return int(name, 16)
        except ValueError:
            return None
    for f in cfg.functions.values():
        if f.name == name:
            return f.addr
    # match stripped import thunks (e.g. "memcpy" vs "_memcpy")
    for f in cfg.functions.values():
        if f.name and f.name.lstrip("_") == name.lstrip("_"):
            return f.addr
    return None


# --------------------------------------------------------------------------
# interprocedural_taint
# --------------------------------------------------------------------------
def interprocedural_taint(
    path: str,
    sink_function: str,
    sink_argument_index: int,
    source_functions: list[str] | None = None,
    max_depth: int = 5,
) -> dict[str, Any]:
    """Backward-trace a sink argument across call sites toward sources."""
    sources = {s.lstrip("_") for s in (source_functions or [])}
    try:
        proj = _project(path)
        cfg = proj.analyses.CFGFast(normalize=True)
        sink_addr = _resolve_callee_addr(cfg, sink_function)
        if sink_addr is None:
            return {
                "status": "error",
                "error": f"Sink function not found: {sink_function}",
            }
        if not 0 <= sink_argument_index < len(_MSX64_ARG_REGS):
            return {
                "status": "error",
                "error": (
                    f"argument index {sink_argument_index} out of range "
                    f"for MS x64 ABI (0..{len(_MSX64_ARG_REGS) - 1})"
                ),
            }
        arg_reg = _MSX64_ARG_REGS[sink_argument_index]
        callgraph = cfg.functions.callgraph
        callers = list(callgraph.predecessors(sink_addr)) if sink_addr in callgraph else []
        flows: list[dict[str, Any]] = []
        visited: set[int] = set()
        for caller_addr in callers:
            if len(flows) >= 64:
                break
            flow = _trace_arg_origin(
                proj, cfg, caller_addr, sink_addr, arg_reg,
                sources, max_depth, visited,
            )
            if flow is not None:
                flows.append(flow)
        return {
            "status": "ready",
            "engine": "angr.ReachingDefinitions",
            "sink_function": sink_function,
            "sink_address": f"0x{sink_addr:x}",
            "sink_argument_index": sink_argument_index,
            "argument_register": arg_reg,
            "source_functions": sorted(sources) or None,
            "caller_count": len(callers),
            "flow_count": len(flows),
            "flows": flows,
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}


def _trace_arg_origin(  # noqa: ANN001,PLR0913
    proj, cfg, caller_addr, sink_addr, arg_reg, sources, max_depth, visited,
):
    if caller_addr in visited or max_depth <= 0:
        return None
    visited.add(caller_addr)
    func = cfg.functions.get(caller_addr)
    if func is None:
        return None
    reg_offset = proj.arch.registers.get(arg_reg)
    if reg_offset is None:
        return None
    off = reg_offset[0]
    rda = proj.analyses.ReachingDefinitions(subject=func, observe_all=True)
    origins: list[dict[str, Any]] = []
    reaches_source = None
    for d in rda.all_definitions:
        atom = d.atom
        if atom.__class__.__name__ != "Register" or atom.reg_offset != off:
            continue
        ins = d.codeloc.ins_addr
        kind = "unknown"
        detail = None
        if ins is not None:
            callee = _callee_at(func, ins)
            if callee is not None:
                cfunc = cfg.functions.get(callee)
                cname = cfunc.name if cfunc else f"0x{callee:x}"
                kind = "call_return"
                detail = cname
                if cname and cname.lstrip("_") in sources:
                    reaches_source = cname
        origins.append({
            "def_addr": f"0x{ins:x}" if ins is not None else None,
            "kind": kind,
            "detail": detail,
        })
    if not origins:
        return None
    return {
        "caller": func.name or f"0x{caller_addr:x}",
        "caller_address": f"0x{caller_addr:x}",
        "arg_register": arg_reg,
        "origins": origins[:16],
        "reaches_source": reaches_source,
        "tainted": reaches_source is not None,
    }


def _callee_at(func, ins_addr: int):  # noqa: ANN001,ANN202
    for site in func.get_call_sites():
        block = _block_addr_of(func, ins_addr)
        if site == block:
            try:
                return func.get_call_target(site)
            except (KeyError, TypeError, ValueError):
                return None
    return None


# --------------------------------------------------------------------------
# constrained_reachability
# --------------------------------------------------------------------------
def constrained_reachability(
    path: str, va: int, sink_address: str, timeout_seconds: int = 60,
) -> dict[str, Any]:
    """Symbolic explore from va to sink, seeded with value-range constraints."""
    try:
        import angr  # noqa: F401 -- error types
        import claripy

        sink_ea = int(sink_address, 16) if isinstance(sink_address, str) else sink_address
        proj = _project(path)
        cfg, func = _cfg_and_func(proj, va)
        if func is None:
            return _no_func(va)
        vr = value_ranges(path, va)
        state = proj.factory.blank_state(addr=va)
        applied: list[str] = []
        if vr.get("status") == "ready":
            for entry in vr.get("ranges", []):
                reg = entry["register"]
                if not entry.get("bounded") or not entry.get("concrete_values"):
                    continue
                if reg not in proj.arch.registers:
                    continue
                lo = int(entry["min"], 16)
                hi = int(entry["max"], 16)
                if lo == hi:
                    continue
                try:
                    sym = getattr(state.regs, reg)
                    state.solver.add(claripy.And(sym >= lo, sym <= hi))
                    applied.append(f"{reg} in [{entry['min']},{entry['max']}]")
                except (AttributeError, TypeError, ValueError):
                    continue
        simgr = proj.factory.simulation_manager(state)
        t0 = time.monotonic()
        simgr.explore(find=sink_ea, timeout=timeout_seconds)
        elapsed = round(time.monotonic() - t0, 2)
        found = bool(simgr.found)
        steps = 0
        constraint_count = 0
        if found:
            win = simgr.found[0]
            steps = len(list(win.history.bbl_addrs))
            constraint_count = len(win.solver.constraints)
        return {
            "status": "ready",
            "function": f"0x{va:x}",
            "sink": f"0x{sink_ea:x}",
            "engine": "angr.explore+value_ranges",
            "feasible": found,
            "verdict": "feasible" if found else "infeasible_or_timeout",
            "constraints_applied": applied,
            "constraint_count_at_sink": constraint_count,
            "blocks_to_sink": steps,
            "elapsed_s": elapsed,
            "unconstrained": len(simgr.unconstrained) if hasattr(simgr, "unconstrained") else 0,
        }
    except Exception as exc:  # noqa: BLE001
        return _err(va, exc)


# --------------------------------------------------------------------------
# query_ctree / hexrays_warnings  (angr decompiler)
# --------------------------------------------------------------------------
_CALL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*)\)")


def _decompile_text(proj, cfg, func):  # noqa: ANN001,ANN202
    dec = proj.analyses.Decompiler(func, cfg=cfg.model)
    text = dec.codegen.text if dec.codegen else None
    return dec, text


def query_ctree(  # noqa: PLR0913
    path: str,
    va: int,
    target_function: str = "",
    argument_index: int | None = None,
    contains_operation: str = "",
    operand_type_is: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """Query the angr-decompiled C for call expressions matching predicates."""
    try:
        proj = _project(path)
        cfg, func = _cfg_and_func(proj, va)
        if func is None:
            return _no_func(va)
        _dec, text = _decompile_text(proj, cfg, func)
        if not text:
            return {
                "status": "ready", "function": f"0x{va:x}",
                "engine": "angr.Decompiler", "match_count": 0, "matches": [],
            }
        matches: list[dict[str, Any]] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in _CALL_RE.finditer(line):
                callee, args_src = m.group(1), m.group(2)
                if callee in ("if", "for", "while", "switch", "sizeof", "return"):
                    continue
                if target_function and target_function not in callee:
                    continue
                if contains_operation and contains_operation not in m.group(0):
                    continue
                args = [a.strip() for a in args_src.split(",") if a.strip()]
                if argument_index is not None:
                    if argument_index >= len(args):
                        continue
                    if operand_type_is and operand_type_is not in args[argument_index]:
                        continue
                elif operand_type_is and not any(operand_type_is in a for a in args):
                    continue
                matches.append({
                    "line": lineno,
                    "callee": callee,
                    "arguments": args,
                    "argument_count": len(args),
                    "text": m.group(0).strip()[:200],
                })
                if len(matches) >= limit:
                    break
            if len(matches) >= limit:
                break
        return {
            "status": "ready",
            "function": f"0x{va:x}",
            "engine": "angr.Decompiler",
            "predicates": {
                "target_function": target_function or None,
                "argument_index": argument_index,
                "contains_operation": contains_operation or None,
                "operand_type_is": operand_type_is or None,
            },
            "match_count": len(matches),
            "truncated": len(matches) >= limit,
            "matches": matches,
        }
    except Exception as exc:  # noqa: BLE001
        return _err(va, exc)


def hexrays_warnings(path: str, va: int) -> dict[str, Any]:
    """Return angr decompiler diagnostics for a function."""
    try:
        proj = _project(path)
        cfg, func = _cfg_and_func(proj, va)
        if func is None:
            return _no_func(va)
        dec, text = _decompile_text(proj, cfg, func)
        warnings: list[dict[str, Any]] = []
        for err in getattr(dec, "errors", []) or []:
            warnings.append({"severity": "error", "message": str(err)[:300]})
        for name, err in (getattr(dec, "named_errors", {}) or {}).items():
            warnings.append({
                "severity": "error", "phase": str(name),
                "message": str(err)[:300],
            })
        # Structural diagnostics the decompiler text exposes.
        if text:
            if "/* " in text and "unsupported" in text.lower():
                warnings.append({
                    "severity": "warning",
                    "message": "decompiler emitted unsupported-construct comment",
                })
            unresolved = text.count("UNRESOLVED") + text.count("unknown_")
            if unresolved:
                warnings.append({
                    "severity": "warning",
                    "message": f"{unresolved} unresolved reference(s) in output",
                })
        return {
            "status": "ready",
            "function": f"0x{va:x}",
            "engine": "angr.Decompiler",
            "decompiled": text is not None,
            "warning_count": len(warnings),
            "warnings": warnings,
        }
    except Exception as exc:  # noqa: BLE001
        return _err(va, exc)


# --------------------------------------------------------------------------
# detect_protocol_state_machine
# --------------------------------------------------------------------------
def detect_protocol_state_machine(path: str, va: int) -> dict[str, Any]:
    """Heuristic: a looping function dispatching on a reassigned state var."""
    try:
        proj = _project(path)
        cfg, func = _cfg_and_func(proj, va)
        if func is None:
            return _no_func(va)

        # Back edge => loop; required for an iterating state machine.
        tg = func.transition_graph
        block_addrs = {b.addr for b in func.blocks}
        has_loop = any(
            dst.addr in block_addrs and dst.addr <= src.addr
            for src, dst in tg.edges()
            if hasattr(src, "addr") and hasattr(dst, "addr")
        )

        # Collect constants the function compares against and writes, per
        # register: a state variable is compared to several constants
        # (the states) and assigned several constants (the transitions).
        rda = proj.analyses.ReachingDefinitions(subject=func, observe_all=True)
        per_reg_consts: dict[str, set[int]] = {}
        for d in rda.all_definitions:
            atom = d.atom
            if atom.__class__.__name__ != "Register":
                continue
            name = _reg_name(proj, atom.reg_offset, atom.size)
            seen: set[int] = set()
            for ld in rda.model.observed_results.values():
                try:
                    vals, _ = _concrete_ints(ld.get_values(atom))
                except (KeyError, TypeError):
                    vals = []
                seen.update(vals)
            if seen:
                per_reg_consts.setdefault(name, set()).update(seen)

        candidates = [
            {"register": r, "states": sorted(f"0x{v:x}" for v in c), "state_count": len(c)}
            for r, c in per_reg_consts.items()
            if len(c) >= 3
        ]
        candidates.sort(key=lambda x: -x["state_count"])

        # Count comparison/branch density as corroborating evidence.
        branch_blocks = sum(
            1 for b in func.blocks
            if b.vex.jumpkind == "Ijk_Boring" and len(list(tg.successors(
                next((n for n in tg.nodes() if getattr(n, "addr", None) == b.addr), b),
            ))) > 1
        )

        is_sm = has_loop and bool(candidates) and branch_blocks >= 2
        confidence = "none"
        if is_sm:
            confidence = "high" if candidates[0]["state_count"] >= 5 else "medium"
        elif candidates and has_loop:
            confidence = "low"

        return {
            "status": "ready",
            "function": f"0x{va:x}",
            "engine": "angr.CFG+ReachingDefinitions",
            "is_state_machine": is_sm,
            "confidence": confidence,
            "has_loop": has_loop,
            "branching_blocks": branch_blocks,
            "state_variable_candidates": candidates[:5],
        }
    except Exception as exc:  # noqa: BLE001
        return _err(va, exc)
