"""Reverser toolbelt: Miasm-backed analysis extractors.

Pure functions consumed by ``server.py`` inside a background-thread
executor. Every function accepts a ``Path`` to a PE and a function VA,
returns a JSON-serializable ``dict``, and never raises out. On failure
each function returns ``{"error": "<reason>"}`` so the caller can wrap
it into a status envelope.

Four exports:
    * ``get_microcode`` -- lift every basic block into Miasm IR.
    * ``detect_stack_strings`` -- reconstruct ASCII runs written to
      the stack frame.
    * ``generate_yara_rule`` -- byte pattern with position-dependent
      relocations wildcarded to ``??``.
    * ``stack_frame`` -- prologue analysis (frame size, saved regs,
      referenced stack slots).

Backend shape notes (verified against ``cff_helpers._extract_block_info``
and ``BlockInfo.to_dict`` in ``cff_techniques._types``):
    * Block ``address`` is a hex string like ``"0x14000f2a0"`` in the
      serialized dict form; ``successors`` / ``predecessors`` are
      hex-string lists; ``cmp_values`` are hex strings.
    * Instruction keys are ``offset`` (hex string after serialization),
      ``mnemonic``, ``operands`` (NOT ``operands_str``), and ``size``.
    * ``stack_byte_writes`` on a block is an ``int`` COUNT, not a list
      of write records, so per-string reconstruction has to walk
      instruction operands directly.
"""
from __future__ import annotations

import re
import string
from pathlib import Path
from typing import Any

from .cff_analysis import disassemble_function
from .lief_backend import LiefBackend
from .miasm_tools import miasm_lift_ir
from .pe_reader import PEReader

__all__ = [
    "get_microcode",
    "detect_stack_strings",
    "generate_yara_rule",
    "stack_frame",
]

_MAX_IR_ASSIGNMENTS = 2000
_MAX_LIFT_BYTES = 4096

_HEX_ADDR_RE = re.compile(r"^0x([0-9a-fA-F]+)$")
# MOV BYTE PTR [RSP+off], imm8 / [RBP-off], imm8 -- accepts several
# common miasm renderings ("BYTE PTR [RSP + 0x10], 0x41", etc.).
_STACK_MOV_RE = re.compile(
    r"""^\s*(?:BYTE\s+PTR\s+)?
        (?:byte\s+ptr\s+)?
        \[\s*(?P<base>[RE]SP|[RE]BP)
        \s*(?P<sign>[+\-])\s*
        (?P<off>0x[0-9a-fA-F]+|\d+)\s*\]
        \s*,\s*(?P<imm>0x[0-9a-fA-F]+|\d+)\s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)
# Any stack slot reference for variable enumeration.
_STACK_SLOT_RE = re.compile(
    r"\[\s*(?P<base>[RE][SB]P)\s*(?P<sign>[+\-])\s*(?P<off>0x[0-9a-fA-F]+|\d+)\s*\]",
    re.IGNORECASE,
)
# SUB RSP, imm -- prologue frame allocation.
_SUB_RSP_RE = re.compile(
    r"^\s*(?P<reg>[RE]SP)\s*,\s*(?P<imm>0x[0-9a-fA-F]+|\d+)\s*$",
    re.IGNORECASE,
)
_PUSH_REG_RE = re.compile(r"^\s*(?P<reg>[A-Za-z][A-Za-z0-9]+)\s*$")
# Common branch mnemonics whose long-form encoding embeds a rel32 in
# the trailing 4 bytes of the instruction.
_BRANCH_MNEMONICS = {
    "CALL", "JMP",
    "JZ", "JNZ", "JE", "JNE", "JL", "JG", "JLE", "JGE",
    "JA", "JB", "JAE", "JBE", "JS", "JNS", "JC", "JNC",
    "JO", "JNO", "JP", "JNP", "JPE", "JPO", "JCXZ", "JECXZ", "JRCXZ",
}
_PRINTABLE = set(bytes(string.printable[:-6], "ascii"))  # drop \t\n\r\x0b\x0c\x00 tail


def _parse_hex_addr(value: Any) -> int | None:
    """Parse ``"0x..."`` hex-string addresses; returns ``None`` on miss."""
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        m = _HEX_ADDR_RE.match(value.strip())
        if m is not None:
            return int(m.group(1), 16)
    return None


def _parse_int_operand(text: str) -> int | None:
    """Parse a decimal or ``0x...`` immediate; return ``None`` on failure."""
    text = text.strip()
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text)
    except ValueError:
        return None


def _instr_bytesize(instr: dict[str, Any]) -> int:
    """Extract the byte size of one instruction; fallback ``0`` on miss."""
    size = instr.get("size")
    if isinstance(size, int):
        return size
    return 0


def _block_bytesize(block: dict[str, Any]) -> int:
    """Sum of instruction byte sizes for one serialized block."""
    return sum(_instr_bytesize(i) for i in block.get("instructions", []))


def _block_addr(block: dict[str, Any]) -> int | None:
    """Return the block's start VA as an integer."""
    return _parse_hex_addr(block.get("address"))


# ---------------------------------------------------------------------------
# 1. Microcode / Miasm IR
# ---------------------------------------------------------------------------

def get_microcode(
    pe_path: Path, func_va: int, arch: str = "",
) -> dict[str, Any]:
    """Lift every basic block of ``func_va`` into Miasm IR.

    Args:
        pe_path: Path to the PE on disk.
        func_va: Function entry virtual address.
        arch: Optional architecture override (auto-detected when empty).

    Returns:
        A dict with per-block IR assignments. The result is a plain
        Miasm intermediate representation -- not Hex-Rays microcode --
        and the ``note`` field reflects that.
    """
    cfg = disassemble_function(pe_path, func_va, arch=arch)
    cfg.pop("_blocks_obj", None)
    cfg.pop("_addr_to_block", None)
    if "error" in cfg and not cfg.get("blocks"):
        return {"error": cfg["error"]}

    resolved_arch = cfg.get("arch") or arch or ""
    blocks = cfg.get("blocks", [])

    ir_blocks_out: list[dict[str, Any]] = []
    total_assignments = 0
    truncated = False

    for block in blocks:
        addr = _block_addr(block)
        if addr is None:
            continue
        size = _block_bytesize(block) or 64
        if size > _MAX_LIFT_BYTES:
            size = _MAX_LIFT_BYTES
        lift = miasm_lift_ir(pe_path, addr, size=size, arch=resolved_arch)
        if "error" in lift:
            ir_blocks_out.append({
                "block_address": f"0x{addr:x}",
                "error": lift["error"],
                "assignments": [],
            })
            continue
        for ir_block in lift.get("ir_blocks", []):
            assignments = ir_block.get("assignments", [])
            if total_assignments >= _MAX_IR_ASSIGNMENTS:
                truncated = True
                break
            remaining = _MAX_IR_ASSIGNMENTS - total_assignments
            if len(assignments) > remaining:
                assignments = assignments[:remaining]
                truncated = True
            total_assignments += len(assignments)
            ir_blocks_out.append({
                "block_address": f"0x{addr:x}",
                "loc_key": ir_block.get("loc_key"),
                "assignments": assignments,
            })
        if truncated and total_assignments >= _MAX_IR_ASSIGNMENTS:
            break

    return {
        "backend": "miasm-ir",
        "note": "Miasm intermediate representation, not Hex-Rays microcode",
        "function": f"0x{func_va:x}",
        "arch": resolved_arch,
        "block_count": len(blocks),
        "ir_block_count": len(ir_blocks_out),
        "assignment_count": total_assignments,
        "truncated": truncated,
        "ir_blocks": ir_blocks_out,
    }


# ---------------------------------------------------------------------------
# 2. Stack-string reconstruction
# ---------------------------------------------------------------------------

def _iter_stack_byte_writes(
    blocks: list[dict[str, Any]],
) -> list[tuple[int, int]]:
    """Collect ``(stack_offset, byte_value)`` pairs across all blocks.

    Positive offsets come from ``[RSP+off]``, negative from ``[RBP-off]``
    (the two idioms used by the MSVC/Clang x64 backend). Any write whose
    immediate exceeds one byte is masked to ``0xFF``.
    """
    writes: list[tuple[int, int]] = []
    for block in blocks:
        for instr in block.get("instructions", []):
            if (instr.get("mnemonic") or "").upper() != "MOV":
                continue
            operands = instr.get("operands") or ""
            m = _STACK_MOV_RE.match(operands)
            if m is None:
                continue
            off_val = _parse_int_operand(m.group("off"))
            imm_val = _parse_int_operand(m.group("imm"))
            if off_val is None or imm_val is None:
                continue
            if m.group("sign") == "-":
                off_val = -off_val
            base = m.group("base").upper()
            if base.endswith("BP"):
                # RBP-relative stack slots -- normalize to a stack offset
                # by leaving the sign as-is (the ordering is what matters
                # for contiguity, not the absolute frame origin).
                pass
            writes.append((off_val, imm_val & 0xFF))
    return writes


def _reconstruct_ascii_runs(
    writes: list[tuple[int, int]], min_length: int = 4,
) -> list[dict[str, Any]]:
    """Group writes by contiguous offset; keep printable-ASCII runs."""
    if not writes:
        return []
    # Deduplicate: last write wins for a given offset.
    slot_map: dict[int, int] = {}
    for off, val in writes:
        slot_map[off] = val
    sorted_offsets = sorted(slot_map.keys())

    runs: list[dict[str, Any]] = []
    run_start: int | None = None
    run_bytes: list[int] = []
    prev_off: int | None = None

    def _flush() -> None:
        if run_start is None:
            return
        raw = bytes(run_bytes)
        # Split on non-printable bytes to keep only ASCII runs.
        for match in re.finditer(rb"[\x20-\x7e]{%d,}" % min_length, raw):
            start_local = match.start()
            piece = match.group(0).decode("ascii", errors="replace")
            runs.append({
                "stack_offset": run_start + start_local,
                "value": piece,
                "length": len(piece),
            })

    for off in sorted_offsets:
        val = slot_map[off]
        if prev_off is None or off != prev_off + 1:
            _flush()
            run_start = off
            run_bytes = []
        run_bytes.append(val)
        prev_off = off
    _flush()
    return runs


def detect_stack_strings(
    pe_path: Path, func_va: int, arch: str = "",
) -> dict[str, Any]:
    """Reconstruct printable ASCII runs written to the stack frame.

    Walks every ``MOV BYTE PTR [RSP|RBP+off], imm8`` in the function and
    groups them by contiguous offset. Runs of >=4 printable ASCII bytes
    are returned, ordered by stack offset.
    """
    cfg = disassemble_function(pe_path, func_va, arch=arch)
    cfg.pop("_blocks_obj", None)
    cfg.pop("_addr_to_block", None)
    if "error" in cfg and not cfg.get("blocks"):
        return {"error": cfg["error"]}

    writes = _iter_stack_byte_writes(cfg.get("blocks", []))
    strings_out = _reconstruct_ascii_runs(writes, min_length=4)
    return {
        "stack_strings": strings_out,
        "count": len(strings_out),
        "byte_write_count": len(writes),
    }


# ---------------------------------------------------------------------------
# 3. YARA rule generation
# ---------------------------------------------------------------------------

def _is_branch(mnemonic: str) -> bool:
    """True when the mnemonic emits an rel32 in its long-form encoding."""
    return mnemonic.upper() in _BRANCH_MNEMONICS


def _rip_relative(operands: str) -> bool:
    """True when the operand text references ``RIP`` (case-insensitive)."""
    return "RIP" in operands.upper()


def _wildcard_positions(
    instructions: list[dict[str, Any]], func_start: int,
) -> set[int]:
    """Byte offsets (relative to ``func_start``) that MUST be wildcarded.

    For CALL/JMP/Jcc rel32-form (size >= 5): wildcard the trailing 4
    bytes. For any instruction whose operands reference RIP (LEA/MOV
    with RIP-relative displacement): wildcard the trailing 4 bytes.
    """
    positions: set[int] = set()
    for instr in instructions:
        offset = _parse_hex_addr(instr.get("offset"))
        size = _instr_bytesize(instr)
        if offset is None or size <= 0:
            continue
        rel_off = offset - func_start
        if rel_off < 0:
            continue
        mnemonic = (instr.get("mnemonic") or "").upper()
        operands = instr.get("operands") or ""
        wildcard_last4 = False
        if _is_branch(mnemonic) and size >= 5:
            wildcard_last4 = True
        elif _rip_relative(operands) and size >= 5:
            wildcard_last4 = True
        if wildcard_last4:
            for i in range(4):
                positions.add(rel_off + size - 4 + i)
    return positions


def _extract_ascii_strings(data: bytes, min_len: int = 5) -> list[str]:
    """Return distinct printable ASCII strings of length >= ``min_len``."""
    matches = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    out: list[str] = []
    seen: set[str] = set()
    for raw in matches:
        s = raw.decode("ascii", errors="replace")
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _sanitize_rule_name(name: str) -> str:
    """YARA identifiers: [A-Za-z_][A-Za-z0-9_]{0,127}."""
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not cleaned or not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = "rule_" + cleaned
    return cleaned[:128]


def generate_yara_rule(
    pe_path: Path, func_va: int, func_name: str = "",
    size: int = 0, arch: str = "",
) -> dict[str, Any]:
    """Emit a YARA rule matching the function's byte pattern.

    Position-dependent bytes (rel32 offsets, RIP-relative displacements)
    are wildcarded as ``??`` so the rule survives relocation and small
    code motion. Imports and embedded ASCII strings are surfaced as
    meta/comment fields for the analyst.
    """
    cfg = disassemble_function(pe_path, func_va, arch=arch)
    cfg.pop("_blocks_obj", None)
    cfg.pop("_addr_to_block", None)
    if "error" in cfg and not cfg.get("blocks"):
        return {"error": cfg["error"]}

    blocks = cfg.get("blocks", [])
    if not blocks:
        return {"error": "No blocks disassembled"}

    # Function byte span: from min block address to max(block_end).
    block_addrs: list[int] = []
    block_ends: list[int] = []
    all_instructions: list[dict[str, Any]] = []
    for block in blocks:
        addr = _block_addr(block)
        if addr is None:
            continue
        block_addrs.append(addr)
        block_ends.append(addr + _block_bytesize(block))
        all_instructions.extend(block.get("instructions", []))

    if not block_addrs:
        return {"error": "No resolvable block addresses"}

    start = min(block_addrs)
    end = max(block_ends)
    span = end - start
    if size > 0:
        span = size

    try:
        reader = PEReader(pe_path)
    except (OSError, ValueError) as exc:
        return {"error": f"PE read failed: {exc}"}

    data = reader.read_va(start, span)
    if not data:
        return {"error": f"Cannot read {span} bytes at 0x{start:x}"}

    positions = _wildcard_positions(all_instructions, start)
    hex_bytes: list[str] = []
    for idx, byte in enumerate(data):
        if idx in positions:
            hex_bytes.append("??")
        else:
            hex_bytes.append(f"{byte:02x}")
    # Group 8-per for readability.
    grouped: list[str] = []
    for i in range(0, len(hex_bytes), 8):
        grouped.append(" ".join(hex_bytes[i:i + 8]))
    pattern_body = "\n            ".join(grouped)

    rule_name = _sanitize_rule_name(func_name or f"sub_{func_va:X}")

    imports_meta: list[str] = []
    try:
        raw_imports = LiefBackend.get_imports(pe_path)
        seen_names: set[str] = set()
        for imp in raw_imports:
            name = imp.get("name")
            if isinstance(name, str) and name and name not in seen_names:
                seen_names.add(name)
                imports_meta.append(name)
                if len(imports_meta) >= 8:
                    break
    except (OSError, ValueError, FileNotFoundError):
        imports_meta = []

    ascii_strings = _extract_ascii_strings(data, min_len=5)[:6]

    meta_lines: list[str] = [
        f'        function = "0x{func_va:x}"',
        f'        byte_count = "{len(data)}"',
        f'        wildcard_count = "{len(positions)}"',
    ]
    if imports_meta:
        joined = ", ".join(imports_meta)
        # YARA meta strings must be one line.
        meta_lines.append(f'        imports_sample = "{joined}"')
    if ascii_strings:
        joined = " | ".join(s.replace('"', "'") for s in ascii_strings)
        meta_lines.append(f'        ascii_sample = "{joined[:200]}"')

    rule_text = (
        f"rule {rule_name}\n"
        f"{{\n"
        f"    meta:\n"
        + "\n".join(meta_lines) + "\n"
        f"    strings:\n"
        f"        $c = {{\n"
        f"            {pattern_body}\n"
        f"        }}\n"
        f"    condition:\n"
        f"        $c\n"
        f"}}\n"
    )

    return {
        "rule": rule_text,
        "rule_name": rule_name,
        "byte_count": len(data),
        "wildcard_count": len(positions),
        "imports_sample": imports_meta,
        "ascii_sample": ascii_strings,
    }


# ---------------------------------------------------------------------------
# 4. Stack frame analysis
# ---------------------------------------------------------------------------

def _entry_block(blocks: list[dict[str, Any]], func_va: int) -> dict[str, Any] | None:
    """Return the block whose address matches ``func_va``, else the first."""
    for block in blocks:
        if _block_addr(block) == func_va:
            return block
    return blocks[0] if blocks else None


def _analyze_prologue(entry: dict[str, Any]) -> tuple[int, list[str], bool]:
    """Return ``(frame_size, saved_regs, uses_frame_pointer)``.

    Only inspects instructions up to the first non-prologue mnemonic
    (anything past the SUB RSP frame allocation counts as body).
    """
    frame_size = 0
    saved: list[str] = []
    uses_bp = False
    seen_sub_rsp = False
    for instr in entry.get("instructions", []):
        mnemonic = (instr.get("mnemonic") or "").upper()
        operands = instr.get("operands") or ""
        if mnemonic == "PUSH" and not seen_sub_rsp:
            m = _PUSH_REG_RE.match(operands)
            if m is not None:
                saved.append(m.group("reg").upper())
            continue
        if mnemonic == "SUB":
            m = _SUB_RSP_RE.match(operands)
            if m is not None:
                val = _parse_int_operand(m.group("imm"))
                if val is not None:
                    frame_size = val
                    seen_sub_rsp = True
                    continue
        if mnemonic == "MOV" and "RBP" in operands.upper() and "RSP" in operands.upper():
            # MOV RBP, RSP -- classic frame pointer setup.
            uses_bp = True
            continue
        # First instruction that isn't a recognized prologue member ends
        # the prologue scan.
        if seen_sub_rsp:
            break
    return frame_size, saved, uses_bp


def _collect_stack_slots(
    blocks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate distinct stack slot offsets referenced across all blocks."""
    counts: dict[int, int] = {}
    for block in blocks:
        for instr in block.get("instructions", []):
            operands = instr.get("operands") or ""
            for m in _STACK_SLOT_RE.finditer(operands):
                off = _parse_int_operand(m.group("off"))
                if off is None:
                    continue
                if m.group("sign") == "-":
                    off = -off
                counts[off] = counts.get(off, 0) + 1
    result = [
        {"offset": off, "references": counts[off]}
        for off in sorted(counts.keys())
    ]
    return result


def stack_frame(
    pe_path: Path, func_va: int, arch: str = "",
) -> dict[str, Any]:
    """Prologue analysis: frame size, saved registers, referenced slots."""
    cfg = disassemble_function(pe_path, func_va, arch=arch)
    cfg.pop("_blocks_obj", None)
    cfg.pop("_addr_to_block", None)
    if "error" in cfg and not cfg.get("blocks"):
        return {"error": cfg["error"]}

    blocks = cfg.get("blocks", [])
    entry = _entry_block(blocks, func_va)
    if entry is None:
        return {"error": "No entry block"}

    frame_size, saved_regs, uses_bp = _analyze_prologue(entry)
    stack_vars = _collect_stack_slots(blocks)

    return {
        "frame_size": frame_size,
        "saved_registers": saved_regs,
        "uses_frame_pointer": uses_bp,
        "stack_variables": stack_vars,
        "variable_count": len(stack_vars),
    }

