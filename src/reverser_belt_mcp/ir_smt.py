"""IR -> SMT-LIB (QF_BV) front-end backed by miasm.

Builds solver scripts from miasm IR expressions (via
``miasm.ir.translators.smt2.TranslatorSMT2``). The proof tools in
``proof.py`` call into this module first; when the target construct
cannot be encoded through the IR path they fall back to the legacy
string-oriented builders and record the fact under
``unsupported_nodes``.

The primitives here are intentionally small:

* ``lift_function``   -- disassemble + lift a function to an IR CFG
  using the same pattern already exercised in ``cff_analysis``.
* ``expr_to_smtlib``  -- translate a single miasm ``Expr`` to a term
  string, returning the declarations the translator emitted.
* ``build_overflow_script``    -- signed multiplication overflow.
* ``build_predicate_scripts``  -- opaque-predicate (true/not-true).
* ``build_equivalence_script`` -- assert ``(not (= a b))``.

All script builders return complete SMT-LIB 2 text ready for
``smt_prover.solve_smtlib``. Terms are always constructed via
``TranslatorSMT2`` so the generated SMT is consistent with what
miasm's own emitter would produce for an IR-derived expression.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

__all__ = [
    "lift_function",
    "make_translator",
    "expr_to_smtlib",
    "bv_const",
    "declare_bitvec",
    "build_overflow_script",
    "build_predicate_scripts",
    "build_equivalence_script",
    "translate_symbolic_arg",
]


# ---------------------------------------------------------------------------
# Lift
# ---------------------------------------------------------------------------

def lift_function(
    pe_path: Path,
    func_va: int,
    arch: str = "",
) -> dict[str, Any]:
    """Disassemble + lift ``func_va`` in ``pe_path`` to an IR CFG.

    Mirrors the pattern used in ``cff_analysis.emulate_concrete``
    (follow_call=False, dontdis_retcall=False). Returns a dict with
    ``ircfg``, ``loc_db``, ``machine``, ``lifter``, ``arch``, and
    ``ptr_bits`` on success, or ``{"error": ...}`` on failure.
    """
    from miasm.analysis.machine import Machine
    from miasm.core.bin_stream import bin_stream_str
    from miasm.core.locationdb import LocationDB

    from .cff_helpers import _detect_arch, _load_text_section, _ptr_size

    if not arch:
        arch = _detect_arch(pe_path)
    if not arch:
        return {"error": "Unsupported binary format"}

    ptr_bits = _ptr_size(arch)
    text_bytes, text_base, text_size = _load_text_section(pe_path)
    if not text_bytes or not (text_base <= func_va < text_base + text_size):
        return {"error": f"address 0x{func_va:x} not in .text"}

    try:
        machine = Machine(arch)
        loc_db = LocationDB()
        bs = bin_stream_str(text_bytes, base_address=text_base)
        mdis = machine.dis_engine(bs, loc_db=loc_db)
        mdis.follow_call = False
        mdis.dontdis_retcall = False
        lifter = machine.lifter_model_call(loc_db)
        ircfg = lifter.new_ircfg()
        cfg = mdis.dis_multiblock(func_va)
        for blk in cfg.blocks:
            lifter.add_asmblock_to_ircfg(blk, ircfg)
    except (ValueError, RuntimeError, KeyError, AttributeError) as exc:
        return {"error": f"lift failed: {exc}"}

    return {
        "arch": arch,
        "ptr_bits": ptr_bits,
        "machine": machine,
        "loc_db": loc_db,
        "lifter": lifter,
        "ircfg": ircfg,
        "asm_cfg": cfg,
        "text_base": text_base,
        "text_size": text_size,
    }


# ---------------------------------------------------------------------------
# Translator glue
# ---------------------------------------------------------------------------

def make_translator() -> Any:
    """Return a fresh ``TranslatorSMT2`` instance.

    A fresh translator is used per script so ``_bitvectors`` only
    tracks declarations relevant to the current query.
    """
    from miasm.ir.translators.smt2 import TranslatorSMT2
    return TranslatorSMT2()


def expr_to_smtlib(expr: Any) -> tuple[str, list[str], dict[str, int]]:
    """Translate a miasm ``Expr`` to ``(term, decls, bitvectors)``.

    ``decls`` are ``(declare-fun ...)`` lines emitted for every free
    bitvector the translator observed. ``bitvectors`` is a copy of
    the translator's declaration table (name -> width) so callers can
    reuse the same names when composing multiple terms.

    Raises ``ValueError`` on unsupported IR ops.
    """
    from miasm.ir.translators.smt2 import declare_bv
    try:
        translator = make_translator()
        term = translator.from_expr(expr)
    except (NotImplementedError, ValueError, KeyError, AttributeError) as exc:
        raise ValueError(f"cannot translate expr: {exc}") from exc

    decls: list[str] = []
    bvs: dict[str, int] = {}
    for name, size in translator._bitvectors.items():
        decls.append(declare_bv(name, size))
        bvs[name] = int(size)
    return term, decls, bvs


def bv_const(value: int, width: int) -> str:
    """Return the SMT-LIB literal for ``value`` as a ``width``-bit BV."""
    mask = (1 << width) - 1
    return f"(_ bv{value & mask} {width})"


def declare_bitvec(name: str, width: int) -> str:
    """Return ``(declare-fun name () (_ BitVec width))``."""
    from miasm.ir.translators.smt2 import declare_bv
    return declare_bv(name, width)


# ---------------------------------------------------------------------------
# Script builders
# ---------------------------------------------------------------------------

def _script_header(logic: str = "QF_BV") -> list[str]:
    return [
        f"(set-logic {logic})",
        "(set-option :produce-models true)",
    ]


def build_overflow_script(
    operand_names: list[str],
    width: int,
    *,
    extra_asserts: list[str] | None = None,
    require_positive_operands: bool = True,
) -> str:
    """Signed multiplication overflow script.

    Two ``width``-bit variables named ``operand_names[0]`` and
    ``operand_names[1]`` are declared. The predicate encoded is
    the classic ``sext(a * b) != sext(a) * sext(b)`` -- true iff
    the truncated product loses bits versus the full-width product.
    ``extra_asserts`` are appended verbatim before ``(check-sat)``
    so callers may supply already-encoded gate constraints.
    """
    from miasm.expression.expression import ExprId, ExprOp

    if len(operand_names) < 2:
        raise ValueError("need two operand names")
    a_name, b_name = operand_names[0], operand_names[1]

    a = ExprId(a_name, width)
    b = ExprId(b_name, width)
    prod = ExprOp("*", a, b)
    a_term, a_decls, _ = expr_to_smtlib(a)
    b_term, b_decls, _ = expr_to_smtlib(b)
    prod_term, prod_decls, _ = expr_to_smtlib(prod)

    lines = _script_header()
    lines.append(f"; overflow proof for {a_name} * {b_name} at {width} bits")
    seen: set[str] = set()
    for decl in a_decls + b_decls + prod_decls:
        if decl not in seen:
            lines.append(decl)
            seen.add(decl)

    if require_positive_operands:
        zero = bv_const(0, width)
        lines.append(f"(assert (bvsgt {a_term} {zero}))")
        lines.append(f"(assert (bvsgt {b_term} {zero}))")

    if extra_asserts:
        for asrt in extra_asserts:
            lines.append(asrt)

    # sext both operands to 2*width and multiply -> full-width product.
    ext_a = f"((_ sign_extend {width}) {a_term})"
    ext_b = f"((_ sign_extend {width}) {b_term})"
    full = f"(bvmul {ext_a} {ext_b})"
    trunc_ext = f"((_ sign_extend {width}) {prod_term})"
    lines.append(f"(assert (not (= {full} {trunc_ext})))")

    lines.append("(check-sat)")
    lines.append(f"(get-value ({a_term} {b_term}))")
    return "\n".join(lines)


def build_predicate_scripts(
    cond_term: str,
    decls: list[str],
    variables: list[str],
    width: int,
) -> tuple[str, str]:
    """Return ``(assert_cond, assert_not_cond)`` scripts.

    ``cond_term`` is the boolean SMT-LIB term for the branch
    condition. ``decls`` are the ``(declare-fun ...)`` lines for
    every free variable referenced by ``cond_term``. ``variables``
    is the ordered list of names for the ``get-value`` call.
    """
    del width  # kept for signature stability with legacy callers.
    prefix = _script_header() + list(decls)
    getval = ""
    if variables:
        getval = f"(get-value ({' '.join(variables)}))"

    true_script = "\n".join(
        prefix
        + [f"(assert {cond_term})", "(check-sat)", getval]
    ).rstrip()
    false_script = "\n".join(
        prefix
        + [f"(assert (not {cond_term}))", "(check-sat)", getval]
    ).rstrip()
    return true_script, false_script


def build_equivalence_script(
    a_term: str,
    b_term: str,
    decls: list[str],
    variables: list[str],
) -> str:
    """Assert ``(not (= a_term b_term))``; UNSAT proves equivalence."""
    lines = _script_header() + list(decls)
    lines.append(f"(assert (not (= {a_term} {b_term})))")
    lines.append("(check-sat)")
    if variables:
        lines.append(f"(get-value ({' '.join(variables)}))")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Symbolic execution helper (opportunistic)
# ---------------------------------------------------------------------------

_X64_ARG_REGS = ("RCX", "RDX", "R8", "R9")
_X86_ARG_STACK = True  # cdecl / stdcall push args, harder to model here.


def translate_symbolic_arg(
    lift_result: dict[str, Any],
    call_address: int,
    arg_index: int,
) -> dict[str, Any]:
    """Best-effort symbolic capture of a call site argument.

    Runs miasm's ``SymbolicExecutionEngine`` from the function entry
    until it reaches the IR block whose asm-block ends at
    ``call_address``. Then reads the argument register for ``arg_index``
    (x64 Windows/System-V calling convention) and translates the
    resulting symbolic Expr to an SMT-LIB term.

    Returns ``{"expr": Expr, "term": str, "decls": [...],
    "bitvectors": {...}}`` on success, or ``{"error": ...}`` otherwise.

    This path is opportunistic: on x86 (stack args) or when the arg
    register was not touched symbolically, ``{"error": ...}`` is
    returned so callers can fall back cleanly.
    """
    from miasm.expression.expression import ExprId, ExprInt
    from miasm.ir.symbexec import SymbolicExecutionEngine

    ircfg = lift_result.get("ircfg")
    lifter = lift_result.get("lifter")
    arch = lift_result.get("arch", "")
    if ircfg is None or lifter is None:
        return {"error": "no ircfg"}
    if "x86_64" not in arch and "amd64" not in arch:
        return {"error": f"symbolic arg capture not supported on arch={arch}"}
    if arg_index < 0 or arg_index >= len(_X64_ARG_REGS):
        return {"error": f"arg_index {arg_index} out of range for x64"}

    reg_name = _X64_ARG_REGS[arg_index]
    sb = SymbolicExecutionEngine(lifter)

    # Bounded walk. Stop once we visit an IR block whose successor is
    # the call site, or when we hit a fixed step budget.
    visited: set[Any] = set()
    current = None
    for loc, _ in ircfg.blocks.items():
        current = loc
        break
    if current is None:
        return {"error": "empty ircfg"}

    steps = 0
    while current is not None and steps < 256:
        if current in visited:
            break
        visited.add(current)
        try:
            next_loc = sb.run_block_at(ircfg, current)
        except (NotImplementedError, KeyError, ValueError, AttributeError) as exc:
            return {"error": f"symbex halted: {exc}"}
        steps += 1
        if isinstance(next_loc, ExprInt) and int(next_loc.arg) == call_address:
            break
        # Try to keep walking symbolic control flow best-effort.
        if next_loc is None:
            break
        try:
            current = lift_result["loc_db"].get_offset_location(int(next_loc.arg))
        except (AttributeError, TypeError):
            break

    reg_expr = ExprId(reg_name, 64)
    val = sb.symbols.get(reg_expr, None)
    if val is None or val == reg_expr:
        return {"error": f"{reg_name} was not touched symbolically before 0x{call_address:x}"}

    try:
        term, decls, bvs = expr_to_smtlib(val)
    except ValueError as exc:
        return {"error": str(exc)}
    return {"expr": val, "term": term, "decls": decls, "bitvectors": bvs}
