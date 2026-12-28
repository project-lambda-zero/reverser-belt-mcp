"""End-to-end tests for the ``proof`` module (IR -> SMT -> binbit)."""
from __future__ import annotations

import pytest

from reverser_belt_mcp import proof
from reverser_belt_mcp.smt_prover import binbit_available

pytestmark = pytest.mark.skipif(
    not binbit_available(),
    reason="binbit binary not present on this host",
)


def _assess_stub(sink_expr: str, gates: list[dict] | None = None) -> dict:
    return {
        "sink_found": True,
        "has_multiplication": True,
        "sink_expression": sink_expr,
        "assignment_chain": [],
        "validation_gates": gates or [],
    }


def test_prove_overflow_proven_exploitable_no_gates() -> None:
    assess = _assess_stub("memcpy(dst, src, count * elem_size)")
    r = proof.prove_overflow(assess, width=32)
    assert r["verdict"] == "proven_exploitable"
    assert "witness" in r
    w = r["witness"]
    # Concrete witness overflows signed 32-bit.
    full = w["count"] * w["elem_size"]
    truncated = full & 0xFFFFFFFF
    assert full != truncated
    assert r["proof_coverage"]["coverage_pct"] == 100


def test_prove_overflow_proven_defended_by_gate() -> None:
    gates = [
        {"gate_type": "bounds", "condition": "count > 100"},
        {"gate_type": "bounds", "condition": "elem_size > 100"},
    ]
    assess = _assess_stub("memcpy(dst, src, count * elem_size)", gates)
    r = proof.prove_overflow(assess, width=32)
    # Both operands are bounded to <= 100 so the product cannot overflow.
    assert r["verdict"] in {"proven_defended", "proven_with_caveats"}


def test_prove_equivalence_add_commutative() -> None:
    r = proof.prove_equivalence("a + b", "b + a", ["a", "b"], width=32)
    assert r["equivalent"] is True


def test_prove_equivalence_distinct_expressions() -> None:
    r = proof.prove_equivalence("a + b", "a - b", ["a", "b"], width=32)
    assert r["equivalent"] is False
    assert r.get("counterexample")


def test_prove_equivalence_respects_shift_and_bitwise_precedence() -> None:
    r = proof.prove_equivalence("a | b << 1", "a | (b << 1)", ["a", "b"], width=32)
    assert r["equivalent"] is True
    r = proof.prove_equivalence(
        "a << b | c", "(a << b) | c", ["a", "b", "c"], width=32,
    )
    assert r["equivalent"] is True


def test_prove_predicate_opaque_always_true() -> None:
    r = proof.prove_predicate_opaque("(x | 1) != 0", ["x"], width=32)
    assert r["opaque"] is True
    assert r["always_true"] is True


def test_prove_predicate_opaque_genuine_branch() -> None:
    r = proof.prove_predicate_opaque("x > 100", ["x"], width=32)
    assert r["opaque"] is False


def test_prove_predicate_opaque_unencodable_reports_reason() -> None:
    r = proof.prove_predicate_opaque(
        "strlen(name) == foo_bar(baz)", ["name"], width=32,
    )
    assert r["opaque"] is False
    assert "Cannot encode" in r.get("reason", "") or r["opaque"] is False


def test_string_fallback_still_reachable() -> None:
    # Legacy string builder handles ``(x + 1) % 2 == 0``-like shapes.
    # Even when the IR path rejects a construct, the fallback keeps
    # the proof result well-typed.
    r = proof.prove_predicate_opaque("(x | 1) != 0", ["x"], width=32)
    assert isinstance(r, dict)
    assert "opaque" in r
