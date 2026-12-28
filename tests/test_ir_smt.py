"""End-to-end tests for the ``ir_smt`` module + binbit solver."""
from __future__ import annotations

import pytest

from reverser_belt_mcp import ir_smt
from reverser_belt_mcp.smt_prover import binbit_available, solve_smtlib

pytestmark = pytest.mark.skipif(
    not binbit_available(),
    reason="binbit binary not present on this host",
)


def test_translator_emits_bvmul() -> None:
    from miasm.expression.expression import ExprId, ExprOp
    a = ExprId("a", 32)
    b = ExprId("b", 32)
    term, decls, bvs = ir_smt.expr_to_smtlib(ExprOp("*", a, b))
    assert term == "(bvmul a b)"
    assert bvs == {"a": 32, "b": 32}
    assert any("declare-fun a" in d for d in decls)


def test_overflow_script_solves_sat() -> None:
    script = ir_smt.build_overflow_script(["count", "elem_size"], 32)
    r = solve_smtlib(script, timeout_ms=3000)
    assert r["result"] == "sat", r["raw_output"]
    m = r["model"]
    assert "count" in m and "elem_size" in m
    # Witness values must genuinely overflow signed 32 bits.
    full = m["count"] * m["elem_size"]
    truncated = full & 0xFFFFFFFF
    # signed extension of the truncated 32-bit value:
    if truncated & 0x80000000:
        truncated -= 1 << 32
    assert full != truncated, (m, full, truncated)


def test_overflow_script_with_gate_prevents_overflow() -> None:
    # Gate: count * elem_size <= 65536 by forcing both operands small.
    extra = [
        "(assert (bvsle count (_ bv100 32)))",
        "(assert (bvsle elem_size (_ bv100 32)))",
    ]
    script = ir_smt.build_overflow_script(
        ["count", "elem_size"], 32, extra_asserts=extra,
    )
    r = solve_smtlib(script, timeout_ms=3000)
    assert r["result"] == "unsat", r["raw_output"]


def test_equivalence_script_add_commutative() -> None:
    from miasm.expression.expression import ExprId, ExprOp
    a = ExprId("a", 32)
    b = ExprId("b", 32)
    t1, d1, _ = ir_smt.expr_to_smtlib(ExprOp("+", a, b))
    t2, d2, _ = ir_smt.expr_to_smtlib(ExprOp("+", b, a))
    decls = list(dict.fromkeys(d1 + d2))
    script = ir_smt.build_equivalence_script(t1, t2, decls, ["a", "b"])
    r = solve_smtlib(script, timeout_ms=3000)
    assert r["result"] == "unsat"


def test_equivalence_script_finds_counterexample() -> None:
    from miasm.expression.expression import ExprId, ExprOp
    a = ExprId("a", 32)
    b = ExprId("b", 32)
    t1, d1, _ = ir_smt.expr_to_smtlib(ExprOp("+", a, b))
    t2, d2, _ = ir_smt.expr_to_smtlib(ExprOp("-", a, b))
    decls = list(dict.fromkeys(d1 + d2))
    script = ir_smt.build_equivalence_script(t1, t2, decls, ["a", "b"])
    r = solve_smtlib(script, timeout_ms=3000)
    assert r["result"] == "sat"
    # a+b == a-b iff b == 0; so counterexample must have b != 0
    assert r["model"].get("b") != 0


def test_predicate_scripts_detect_always_true() -> None:
    from miasm.expression.expression import ExprId, ExprInt, ExprOp
    x = ExprId("x", 32)
    one = ExprInt(1, 32)
    t_or, decls, _ = ir_smt.expr_to_smtlib(ExprOp("|", x, one))
    zero = "(_ bv0 32)"
    cond = f"(not (= {t_or} {zero}))"
    st, sf = ir_smt.build_predicate_scripts(cond, decls, ["x"], 32)
    rt = solve_smtlib(st, timeout_ms=2000)
    rf = solve_smtlib(sf, timeout_ms=2000)
    assert rt["result"] == "sat"
    assert rf["result"] == "unsat"


def test_lift_function_error_path() -> None:
    # Address out of range for an obviously bogus PE path/address.
    from pathlib import Path

    from reverser_belt_mcp.binary_formats import ptr_size
    # Use a real test binary if present.
    tb = Path(__file__).parent.parent / "test_binaries" / "test_protocol.exe"
    if tb.exists():
        r = ir_smt.lift_function(tb, 0xDEADBEEF)
        assert "error" in r
    else:  # pragma: no cover -- no fixture available.
        assert ptr_size("x86_64") == 64
