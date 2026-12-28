"""Miasm-based call/data edge extraction for the function index.

Replaces the old kuna decompile-all enrichment path. Instead of running a
whole-binary decompile (unbounded on large images) we disassemble each
function with ``miasm`` directly on the ``.text`` section bytes, then read
call and data operands off the instruction stream. That is bounded per
function, safe to skip on failure, and fast enough for multi-thousand
function binaries: the machine object, IAT map, PE reader, section bytes,
and string table are built ONCE per binary and shared across every function.

Public entry points:

    build_call_edges(pe_path, functions)
        Return a dict keyed by function VA holding the extracted edges
        (callee names, callee addresses, data VAs, matched strings).

    sweep_callers(pe_path, target_va, functions)
        Text-section pass that finds every direct ``call``/``jmp rel32``
        landing on ``target_va`` and maps each site to its containing
        function start, so xrefs_to can surface immediate callers without
        waiting on the full enrichment pass.
"""
from __future__ import annotations

import bisect
import logging
import os
import time
import warnings
from pathlib import Path
from typing import Any

from . import _miasm_compat  # noqa: F401  -- pyparsing shim before miasm
from .cff_helpers import _detect_arch, _load_text_section
from .lief_backend import LiefBackend
from .pe_imports import build_iat_map
from .pe_reader import PEReader

__all__ = [
    "build_call_edges",
    "sweep_callers",
    "EDGE_BUILD_TIMEOUT_ENV",
    "DEFAULT_EDGE_BUILD_TIMEOUT_S",
]

_log = logging.getLogger(__name__)

EDGE_BUILD_TIMEOUT_ENV = "REVERSER_BELT_EDGE_BUILD_TIMEOUT_S"
DEFAULT_EDGE_BUILD_TIMEOUT_S = 900

# Only integer immediates whose value is >= this are considered as
# candidate data pointers. Below this every small constant would look
# like an "address" and spam the results.
_MIN_DATA_VA = 0x1000


def _edge_build_timeout() -> float:
    raw = os.environ.get(EDGE_BUILD_TIMEOUT_ENV)
    if raw:
        try:
            return max(1.0, float(raw))
        except ValueError:
            pass
    return float(DEFAULT_EDGE_BUILD_TIMEOUT_S)


def _iat_name_map(pe_path: Path, lief_backend: LiefBackend | None) -> dict[int, str]:
    """Map ``iat_va -> plain function name`` for every import entry.

    Prefers ``lief`` when available (gives the pure symbol name); falls
    back to the pure-Python ``build_iat_map`` (which yields ``"DLL!name"``)
    and strips the ``DLL!`` prefix.
    """
    result: dict[int, str] = {}
    try:
        backend = lief_backend or LiefBackend()
        for entry in backend.get_imports(pe_path):
            addr = int(entry.get("address") or 0)
            name = str(entry.get("name") or "").strip()
            if addr and name:
                result[addr] = name
    except Exception:
        pass
    if not result:
        for iat_va, label in build_iat_map(pe_path).items():
            _, _, sym = label.partition("!")
            result[iat_va] = sym or label
    return result


def _string_map(pe_path: Path) -> dict[int, str]:
    """Return ``{va: string}`` for every printable string PEReader finds."""
    out: dict[int, str] = {}
    try:
        pe = PEReader(pe_path)
        for s in pe.iter_strings():
            addr_str = s.get("address", "0x0")
            if not addr_str:
                continue
            try:
                va = int(addr_str, 16)
            except (TypeError, ValueError):
                continue
            value = s.get("value", "")
            if value:
                out[va] = value
    except Exception:
        pass
    return out


def _extract_edges(
    func_va: int,
    machine: Any,
    text_bytes: bytes,
    text_base: int,
    boundaries: set[int] | None = None,
) -> tuple[set[int], set[int]]:
    """Disassemble one function; return ``(branch_targets, data_immediates)``.

    ``branch_targets`` are absolute VAs from every ``CALL``/``JMP``/``Jcc``
    with an ``ExprInt``/``ExprLoc`` operand plus every RIP-relative
    indirect ``CALL``/``JMP`` target (used to resolve IAT thunks).
    ``data_immediates`` are absolute VAs from ``LEA``/``MOV`` immediates
    and ``LEA`` RIP-relative addresses (used to find string references).

    ``boundaries`` is the set of every OTHER function's entry VA. It is
    handed to miasm as ``dont_dis`` so ``dis_multiblock`` stops at any
    neighbouring function entry instead of following a tail-call ``JMP``
    or a fall-through into it. The branch operand is still recorded, so the
    tail-call edge survives, but the neighbour's blocks -- and therefore its
    callees -- are not merged into this function's edge set. Without this
    bound, a tail-call ``JMP sub_X`` makes ``dis_multiblock`` disassemble
    ``sub_X`` (and its successors) as part of ``func_va``, over-counting
    callees for every tail-call-terminated function.
    """
    from miasm.core.bin_stream import bin_stream_str
    from miasm.core.locationdb import LocationDB
    from miasm.expression.expression import (
        ExprInt,
        ExprLoc,
        ExprMem,
        ExprOp,
    )

    branch_targets: set[int] = set()
    data_immediates: set[int] = set()

    loc_db = LocationDB()
    bs = bin_stream_str(text_bytes, base_address=text_base)
    mdis = machine.dis_engine(bs, loc_db=loc_db)
    mdis.follow_call = False
    mdis.dontdis_retcall = False
    if boundaries:
        # Stop disassembly at every other function entry (checked as
        # ``offset in self.dont_dis``) so tail-call JMPs and fall-throughs
        # do not merge a neighbour's body into this function's edge set.
        mdis.dont_dis = boundaries

    def _rip_relative_va(line: Any, ptr: Any) -> int | None:
        """Compute ``[RIP + disp]`` -> absolute VA using the instruction end."""
        if not isinstance(ptr, ExprOp) or ptr.op != "+":
            return None
        disp = None
        has_rip = False
        for arg in ptr.args:
            if isinstance(arg, ExprInt):
                disp = int(arg.arg) & ((1 << arg.size) - 1)
                if disp >= (1 << (arg.size - 1)):
                    disp -= 1 << arg.size
            else:
                s = str(arg).upper()
                if "RIP" in s or "IP" in s:
                    has_rip = True
        if not has_rip or disp is None:
            return None
        return int(line.offset) + int(line.l) + disp

    try:
        cfg = mdis.dis_multiblock(func_va)
    except Exception as exc:  # noqa: BLE001 -- miasm raises many types
        _log.debug("disasm failed at 0x%x: %s", func_va, exc)
        return branch_targets, data_immediates

    for block in cfg.blocks:
        for line in block.lines:
            name = (line.name or "").upper()
            args = getattr(line, "args", []) or []
            is_branch = name == "CALL" or name.startswith("J")
            is_lea = name == "LEA"
            is_mov = name == "MOV"
            for arg in args:
                if isinstance(arg, ExprInt):
                    val = int(arg.arg) & ((1 << arg.size) - 1)
                    if is_branch:
                        branch_targets.add(val)
                    elif (is_lea or is_mov) and val >= _MIN_DATA_VA:
                        data_immediates.add(val)
                elif isinstance(arg, ExprLoc):
                    off = loc_db.get_location_offset(arg.loc_key)
                    if off is not None and is_branch:
                        branch_targets.add(int(off))
                elif isinstance(arg, ExprMem):
                    va = _rip_relative_va(line, arg.ptr)
                    if va is None:
                        continue
                    if is_branch:
                        branch_targets.add(va)
                    elif is_lea or is_mov:
                        data_immediates.add(va)

    return branch_targets, data_immediates


def build_call_edges(
    pe_path: str | Path,
    functions: list[dict[str, Any]],
    *,
    lief_backend: LiefBackend | None = None,
    timeout_s: float | None = None,
) -> dict[int, dict[str, Any]]:
    """Extract call and data edges for every function via miasm disassembly.

    Args:
        pe_path: Path to the PE binary on disk.
        functions: Inventory ``[{"address": int, "name": str}, ...]`` from
            ``kuna functions``. Extra keys are ignored.
        lief_backend: Optional pre-built ``LiefBackend`` instance to reuse
            (saves a re-parse when the caller already loaded imports).
        timeout_s: Optional wall-clock cap. Defaults to the value of the
            ``REVERSER_BELT_EDGE_BUILD_TIMEOUT_S`` env var, else
            ``DEFAULT_EDGE_BUILD_TIMEOUT_S``. Functions past the cap get
            empty edges instead of stalling the whole build.

    Returns:
        ``{func_va: {"callees": [name, ...], "callee_addrs": [int, ...],
                     "data_refs": [int, ...], "string_refs": [str, ...]}}``.
        Callee names include intra-binary function names AND import
        symbols (resolved via lief). Every function in ``functions`` has
        a row, even when nothing was resolved.
    """
    path = Path(pe_path)
    result: dict[int, dict[str, Any]] = {}
    for entry in functions:
        addr = int(entry.get("address") or 0)
        if addr and addr not in result:
            result[addr] = {
                "callees": [],
                "callee_addrs": [],
                "data_refs": [],
                "string_refs": [],
            }
    if not result or not path.is_file():
        return result

    try:
        arch = _detect_arch(path)
    except Exception:
        return result
    if not arch:
        return result
    try:
        text_bytes, text_base, _text_size = _load_text_section(path)
    except Exception:
        return result
    if not text_bytes:
        return result

    from miasm.analysis.machine import Machine

    try:
        machine = Machine(arch)
    except Exception as exc:  # noqa: BLE001
        _log.warning("miasm Machine(%s) failed: %s", arch, exc)
        return result

    addr_to_name: dict[int, str] = {}
    entry_addrs: set[int] = set()
    for entry in functions:
        addr = int(entry.get("address") or 0)
        if not addr:
            continue
        entry_addrs.add(addr)
        name = str(entry.get("name") or "").strip()
        if name:
            addr_to_name.setdefault(addr, name)

    iat_map = _iat_name_map(path, lief_backend)
    string_map = _string_map(path)

    deadline = time.monotonic() + (timeout_s if timeout_s is not None else _edge_build_timeout())

    # Silence miasm's asmblock warnings (data mixed into code, cannot disasm
    # at unaligned padding, etc.) so the enrichment stays quiet on huge
    # binaries where thousands of such warnings would otherwise pour out.
    miasm_logger = logging.getLogger("asmblock")
    prev_level = miasm_logger.level
    miasm_logger.setLevel(logging.CRITICAL)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for entry in functions:
                addr = int(entry.get("address") or 0)
                if not addr:
                    continue
                if time.monotonic() >= deadline:
                    _log.warning(
                        "call_edges: wall-clock cap reached; remaining functions get empty edges",
                    )
                    break
                # Bound disassembly at every OTHER function entry. Exclude the
                # current entry (O(1) discard/add on the shared set) so its own
                # first block still disassembles.
                entry_addrs.discard(addr)
                try:
                    branch_targets, data_immediates = _extract_edges(
                        addr, machine, text_bytes, text_base,
                        boundaries=entry_addrs,
                    )
                except Exception as exc:  # noqa: BLE001
                    _log.debug("edge extraction failed at 0x%x: %s", addr, exc)
                    continue
                finally:
                    entry_addrs.add(addr)

                callee_names: list[str] = []
                callee_addrs: list[int] = []
                seen_addrs: set[int] = set()
                seen_names: set[str] = set()

                for target in branch_targets:
                    if target == addr:
                        continue
                    if target in addr_to_name:
                        nm = addr_to_name[target]
                        if nm not in seen_names:
                            seen_names.add(nm)
                            callee_names.append(nm)
                        if target not in seen_addrs:
                            seen_addrs.add(target)
                            callee_addrs.append(target)
                        continue
                    imp_name = iat_map.get(target)
                    if imp_name and imp_name not in seen_names:
                        seen_names.add(imp_name)
                        callee_names.append(imp_name)

                data_refs: list[int] = []
                string_refs: list[str] = []
                seen_data: set[int] = set()
                seen_strings: set[str] = set()
                for va in data_immediates:
                    if va in seen_data:
                        continue
                    seen_data.add(va)
                    data_refs.append(va)
                    text = string_map.get(va)
                    if text and text not in seen_strings:
                        seen_strings.add(text)
                        string_refs.append(text)

                row = result[addr]
                row["callees"] = callee_names
                row["callee_addrs"] = callee_addrs
                row["data_refs"] = data_refs
                row["string_refs"] = string_refs
    finally:
        miasm_logger.setLevel(prev_level)

    return result


# Direct-relative branch opcodes on x86/x64. E8 = CALL rel32,
# E9 = JMP rel32. Short and conditional (0x70..0x7F, 0xEB) branches
# are intra-block; a caller-sweep only needs the rel32 forms because
# every real cross-function call/tail-jmp uses them.
_REL32_OPCODES = (0xE8, 0xE9)


def sweep_callers(
    pe_path: str | Path,
    target_va: int,
    functions: list[dict[str, Any]],
) -> list[int]:
    """Return function start VAs that contain a direct branch to ``target_va``.

    Scans every 5-byte window in ``.text`` looking for ``E8``/``E9`` rel32
    whose computed target equals ``target_va``. Each hit's instruction
    address is mapped back to the enclosing function via the sorted
    inventory. Results are the deduplicated function starts.

    This is bounded by the ``.text`` size (a single linear pass) and does
    not depend on the full ``build_call_edges`` run, so ``xrefs_to`` can
    surface immediate callers even before enrichment finishes.
    """
    import struct

    path = Path(pe_path)
    if not path.is_file():
        return []
    try:
        text_bytes, text_base, text_size = _load_text_section(path)
    except Exception:
        return []
    if not text_bytes or text_size <= 0:
        return []

    starts = sorted({int(f.get("address") or 0) for f in functions if f.get("address")})
    if not starts:
        return []

    def _enclosing_function(instr_va: int) -> int | None:
        idx = bisect.bisect_right(starts, instr_va) - 1
        if idx < 0:
            return None
        return starts[idx]

    callers: set[int] = set()
    n = len(text_bytes)
    limit = n - 5
    i = 0
    while i <= limit:
        op = text_bytes[i]
        if op in _REL32_OPCODES:
            rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
            instr_va = text_base + i
            dst = instr_va + 5 + rel
            if dst == target_va:
                enclosing = _enclosing_function(instr_va)
                if enclosing is not None:
                    callers.add(enclosing)
        i += 1

    return sorted(callers)
