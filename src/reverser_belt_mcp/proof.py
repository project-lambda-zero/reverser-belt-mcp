"""Proof tools -- targeted SMT queries that prove/disprove vulnerability conditions.

Uses binbit (via smt_prover) for millisecond-scale bitvector proofs.
These tools turn heuristic verdicts from assess_exploitability into
proven results with concrete witness values.
"""
from __future__ import annotations

import re
from typing import Any

from . import ir_smt
from .smt_prover import solve_smtlib

# ---------------------------------------------------------------------------
# IR-backed helpers -- shared by prove_equivalence and prove_predicate_opaque.
# ---------------------------------------------------------------------------

_BINOP_TO_MIASM: dict[str, str] = {
    "+": "+", "-": "-", "*": "*",
    "^": "^", "&": "&", "|": "|",
    "<<": "<<", ">>": ">>",
}


def _parse_c_expr_to_miasm(text: str, variables: list[str], width: int) -> Any | None:
    """Very small recursive-descent for the C-expression class the
    legacy string builder handled. Returns a miasm Expr on success,
    None when a construct is out of scope.
    """
    try:
        from miasm.expression.expression import ExprId, ExprInt, ExprOp
    except ImportError:
        return None

    s = text.strip()
    if not s:
        return None

    # Fully parenthesized -- strip outermost balanced parens.
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        matched = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    matched = False
                    break
        if not matched:
            break
        s = s[1:-1].strip()
        if not s:
            return None

    # Lowest precedence first: the selected operator becomes the root, while
    # recursive parses bind higher-precedence operands more tightly. Rightmost
    # selection within each level preserves left associativity.
    for op_chars in ("|", "^", "&", "<<", ">>", "+", "-", "*"):
        idx = _split_at_top_level(s, op_chars)
        if idx is None:
            continue
        left = _parse_c_expr_to_miasm(s[:idx].strip(), variables, width)
        right = _parse_c_expr_to_miasm(s[idx + len(op_chars):].strip(), variables, width)
        if left is None or right is None:
            return None
        return ExprOp(_BINOP_TO_MIASM[op_chars], left, right)

    # Unary ~
    if s.startswith("~"):
        inner = _parse_c_expr_to_miasm(s[1:].strip(), variables, width)
        if inner is None:
            return None
        return ExprOp("^", inner, ExprInt((1 << width) - 1, width))

    # Unary -
    if s.startswith("-") and not s[1:].strip().isdigit():
        inner = _parse_c_expr_to_miasm(s[1:].strip(), variables, width)
        if inner is None:
            return None
        return ExprOp("-", ExprInt(0, width), inner)

    # Bare identifier.
    if s in variables:
        return ExprId(s, width)

    # Integer literal.
    if s.startswith("0x") or s.startswith("0X"):
        try:
            return ExprInt(int(s, 16) & ((1 << width) - 1), width)
        except ValueError:
            return None
    if s.lstrip("-").isdigit():
        try:
            return ExprInt(int(s) & ((1 << width) - 1), width)
        except ValueError:
            return None

    return None


def _split_at_top_level(s: str, op: str) -> int | None:
    """Rightmost top-level (paren-depth 0) occurrence of ``op`` in ``s``.

    Rightmost so ``a - b - c`` parses left-associatively.
    """
    depth = 0
    hit = None
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth -= 1
            i += 1
            continue
        if depth == 0 and s.startswith(op, i):
            # Reject unary minus at position 0 for op == '-'.
            if op == "-" and i == 0:
                i += 1
                continue
            hit = i
        i += 1
    return hit


def _ir_translate_c_expr(
    text: str, variables: list[str], width: int,
) -> tuple[str | None, list[str], list[str]]:
    """Return ``(term, decls, unsupported)`` for a C-like expression.

    ``term`` is ``None`` and ``unsupported`` records the input when the
    IR path AND the legacy string builder both fail.
    """
    expr = _parse_c_expr_to_miasm(text, variables, width)
    if expr is not None:
        try:
            term, decls, _ = ir_smt.expr_to_smtlib(expr)
            return term, decls, []
        except ValueError:
            pass
    # Fallback: legacy string builder.
    fallback = _expr_to_smt(text, variables, width)
    if fallback is not None:
        decls = [ir_smt.declare_bitvec(v, width) for v in variables]
        return fallback, decls, []
    return None, [], [text]


def _ir_translate_c_condition(
    text: str, variables: list[str], width: int,
) -> tuple[str | None, list[str], list[str]]:
    """Translate a C-like boolean condition to an SMT-LIB boolean term.

    Recognises ``lhs OP rhs`` with ``OP`` in
    ``{==, !=, <, <=, >, >=}``; both sides go through
    ``_ir_translate_c_expr``. When no relational operator is found or
    either side fails to encode, the legacy ``_condition_to_smt``
    string builder is consulted before giving up.
    """
    s = text.strip()

    # Look for the rightmost relational op at top level.
    for op in ("==", "!=", "<=", ">=", "<", ">"):
        idx = _split_at_top_level(s, op)
        if idx is None:
            continue
        lhs = s[:idx].strip()
        rhs = s[idx + len(op):].strip()
        lhs_term, lhs_decls, lhs_bad = _ir_translate_c_expr(lhs, variables, width)
        rhs_term, rhs_decls, rhs_bad = _ir_translate_c_expr(rhs, variables, width)
        if lhs_term is None or rhs_term is None:
            break
        smt_op = {
            "==": "=", "!=": "distinct",
            "<": "bvslt", "<=": "bvsle",
            ">": "bvsgt", ">=": "bvsge",
        }[op]
        decls = list(dict.fromkeys(lhs_decls + rhs_decls))
        return f"({smt_op} {lhs_term} {rhs_term})", decls, lhs_bad + rhs_bad

    fallback = _condition_to_smt(text, variables, width)
    if fallback is not None:
        decls = [ir_smt.declare_bitvec(v, width) for v in variables]
        return fallback, decls, []
    return None, [], [text]

__all__ = [
    "prove_overflow", "prove_predicate_opaque", "prove_equivalence",
"prove_bounds_sufficient",
]


def prove_overflow(
    assess_result: dict[str, Any],
    *,
    width: int = 32,
    timeout_ms: int = 5000,
) -> dict[str, Any]:
    """Prove whether an integer overflow is feasible given validation gates.

    Takes the output of assess_exploitability and encodes:
    - Source variables as free bitvectors
    - Validation gates as constraints (conditions that hold at the sink)
    - Overflow predicate on the sink expression's multiplication

    Args:
        assess_result: Output from assess_exploitability (must have
            sink_expression, assignment_chain, validation_gates).
        width: Bitvector width for variables (default 32).
        timeout_ms: Solver timeout.

    Returns:
        Dict with feasible (bool), witness values, and verdict.
    """
    if not assess_result.get("sink_found"):
        return {
            "feasible": False,
            "verdict": "not_applicable",
            "reason": "No sink found in assess_exploitability output.",
            "proof_coverage": _empty_coverage(),
        }

    if not assess_result.get("has_multiplication"):
        return {
            "feasible": False,
            "verdict": "no_multiplication",
            "reason": "Sink expression has no multiplication to overflow.",
            "proof_coverage": _empty_coverage(),
        }

    sink_expr = assess_result.get("sink_expression", "")
    chain = assess_result.get("assignment_chain", [])
    gates = assess_result.get("validation_gates", [])

    # Extract multiplication operands from the sink expression or chain
    mul_operands = _extract_mul_operands(sink_expr, chain)
    if not mul_operands:
        return {
            "feasible": False,
            "verdict": "cannot_encode",
            "reason": f"Could not extract multiplication operands from: {sink_expr}",
            "proof_coverage": _empty_coverage(gates_total=len(gates)),
        }

    # Build SMT-LIB script and capture gate-encoding coverage
    script, gates_encoded, unsupported_nodes = _build_overflow_script(
        mul_operands, gates, width,
    )
    proof_coverage = _build_proof_coverage(
        gates_encoded=gates_encoded,
        gates_total=len(gates),
        unsupported_nodes=unsupported_nodes,
    )

    # Solve
    result = solve_smtlib(script, timeout_ms=timeout_ms)

    if result["result"] == "sat":
        return {
            "feasible": True,
            "verdict": "proven_exploitable",
            "reason": (
                "Integer overflow IS possible despite validation gates. "
                "Witness values trigger the overflow."
            ),
            "witness": result["model"],
            "time_ms": result["time_ms"],
            "script_used": script,
            "proof_coverage": proof_coverage,
        }
    elif result["result"] == "unsat":
        verdict_dict: dict[str, Any] = {
            "feasible": False,
            "verdict": "proven_defended",
            "reason": (
                "Validation gates mathematically prevent overflow for ALL inputs. "
                "The bounds are sufficient."
            ),
            "time_ms": result["time_ms"],
        }
        _apply_coverage_caveat(verdict_dict, proof_coverage)
        verdict_dict["proof_coverage"] = proof_coverage
        return verdict_dict
    else:
        return {
            "feasible": None,
            "verdict": "inconclusive",
            "reason": f"Solver returned: {result['result']}",
            "time_ms": result["time_ms"],
            "raw": result.get("raw_output", ""),
            "proof_coverage": proof_coverage,
        }


def _extract_mul_operands(
    sink_expr: str,
    chain: list[dict[str, str]],
) -> list[str]:
    """Extract variable names involved in multiplication.

    Looks for patterns like:
    - (int)(v10 * v21)
    - v150 * (__int64)v51
    - 4 * v21
    """
    # Direct multiplication in sink expression
    m = re.search(r'(\w+)\s*\*\s*(?:\([^)]*\))?\s*(\w+)', sink_expr)
    if m:
        return [m.group(1), m.group(2)]

    # Check assignment chain for multiplication
    for item in chain:
        rhs = item.get("rhs", "")
        m = re.search(r'(\w+)\s*\*\s*(?:\([^)]*\))?\s*(\w+)', rhs)
        if m:
            return [m.group(1), m.group(2)]

    return []


def _build_overflow_script(
    operands: list[str],
    gates: list[dict[str, str]],
    width: int,
) -> tuple[str, int, list[str]]:
    """Generate SMT-LIB script for overflow proof via ``ir_smt``.

    The overflow predicate itself is built through miasm's
    ``TranslatorSMT2`` (see ``ir_smt.build_overflow_script``). Gate
    conditions still route through the legacy ``_gate_to_smt`` string
    encoder because gate parsing operates on decompiled pseudocode,
    not IR. Every gate ``_gate_to_smt`` cannot encode is recorded in
    ``unsupported_nodes`` -- callers surface that in
    ``proof_coverage``.
    """
    # Extract the additional variables the gate encoder may reference.
    all_vars: set[str] = set()
    for op in operands:
        if not op.isdigit() and not op.startswith("0x"):
            all_vars.add(op)
    for gate in gates:
        cond = gate.get("condition", "")
        for var_match in re.finditer(r"\b(v\d+|a\d+)\b", cond):
            all_vars.add(var_match.group(1))

    # Encode gates that reference only the known variables.
    extra_asserts: list[str] = []
    gates_encoded = 0
    unsupported_nodes: list[str] = []
    for gate in gates:
        gate_type = gate.get("gate_type", "")
        cond = gate.get("condition", "")
        smt_constraint = _gate_to_smt(cond, gate_type, all_vars, width)
        if smt_constraint:
            extra_asserts.append(
                f"; at sink, gate did NOT fire: NOT({cond[:40]})",
            )
            extra_asserts.append(f"(assert (not {smt_constraint}))")
            gates_encoded += 1
        else:
            unsupported_nodes.append(cond)

    # If an operand is a literal, ``ir_smt`` cannot build the predicate
    # from ``ExprId``s alone. Fall back to the legacy string builder
    # for that (rare) shape.
    if any(op.isdigit() or op.startswith("0x") for op in operands[:2]):
        return _legacy_overflow_script(operands, gates, width, extra_asserts,
                                       gates_encoded, unsupported_nodes)

    script = ir_smt.build_overflow_script(
        operands[:2], width, extra_asserts=extra_asserts,
    )

    # Append declarations + get-value for gate-only variables so binbit
    # can hand back a fuller witness.
    extra_vars = sorted(all_vars - set(operands[:2]))
    if extra_vars:
        prelude, tail = script.split("(check-sat)", 1)
        decls = "\n".join(ir_smt.declare_bitvec(v, width) for v in extra_vars)
        script = f"{prelude}{decls}\n(check-sat){tail}"
        # Extend the get-value line.
        if "(get-value" in script:
            script = script.replace(
                "(get-value (",
                "(get-value (" + " ".join(extra_vars) + " ",
                1,
            )

    return script, gates_encoded, unsupported_nodes


def _legacy_overflow_script(
    operands: list[str],
    gates: list[dict[str, str]],
    width: int,
    extra_asserts: list[str],
    gates_encoded: int,
    unsupported_nodes: list[str],
) -> tuple[str, int, list[str]]:
    """Legacy string-only overflow builder.

    Used when an operand is a literal (``ir_smt`` builds from
    ``ExprId``s only). Kept intact so the observable output is
    unchanged for that path; recorded as a fallback construct via
    the ``unsupported_nodes`` marker ``_LITERAL_OPERAND_FALLBACK``.
    """
    all_vars: set[str] = set()
    for op in operands:
        if not op.isdigit() and not op.startswith("0x"):
            all_vars.add(op)
    for gate in gates:
        for m in re.finditer(r"\b(v\d+|a\d+)\b", gate.get("condition", "")):
            all_vars.add(m.group(1))

    lines: list[str] = ["(set-logic QF_BV)",
                        "(set-option :produce-models true)"]
    for var in sorted(all_vars):
        lines.append(f"(declare-const {var} (_ BitVec {width}))")
    lines.extend(extra_asserts)
    op_a = operands[0] if not (operands[0].isdigit()
                               or operands[0].startswith("0x")) \
        else f"(_ bv{_parse_int(operands[0])} {width})"
    op_b = operands[1] if not (operands[1].isdigit()
                               or operands[1].startswith("0x")) \
        else f"(_ bv{_parse_int(operands[1])} {width})"
    for op in operands[:2]:
        if op in all_vars:
            lines.append(f"(assert (bvsgt {op} (_ bv0 {width})))")
    lines.append(
        f"(assert (not (= "
        f"(bvmul ((_ sign_extend {width}) {op_a}) ((_ sign_extend {width}) {op_b})) "
        f"((_ sign_extend {width}) (bvmul {op_a} {op_b})))))",
    )
    lines.append("(check-sat)")
    if all_vars:
        lines.append(f"(get-value ({' '.join(sorted(all_vars))}))")
    unsupported_nodes = list(unsupported_nodes) + ["_LITERAL_OPERAND_FALLBACK"]
    return "\n".join(lines), gates_encoded, unsupported_nodes


def _gate_to_smt(
    condition: str,
    gate_type: str,
    known_vars: set[str],
    width: int,
) -> str | None:
    """Convert a gate condition to SMT-LIB assertion (best-effort).

    Handles common patterns:
    - v10 + a3 > v13 → (bvsgt (bvadd v10 a3) v13)
    - v10 <= 0 → (bvsle v10 bv0)
    - (int)v21 > 256 → (bvsgt v21 bv256)
    """
    cond = condition.strip()

    # Pattern: X + Y > Z or X + Y <= Z
    m = re.match(r'(\w+)\s*\+\s*(\w+)\s*(>|>=|<|<=)\s*(\w+)', cond)
    if m and m.group(1) in known_vars:
        a, b, op, c = m.groups()
        smt_op = {">=": "bvsge", ">": "bvsgt", "<=": "bvsle", "<": "bvslt"}[op]
        b_term = b if b in known_vars else f"(_ bv{_parse_int(b)} {width})"
        c_term = c if c in known_vars else f"(_ bv{_parse_int(c)} {width})"
        return f"({smt_op} (bvadd {a} {b_term}) {c_term})"

    # Pattern: X <= 0 or X > 0
    m = re.match(r'(\w+)\s*(>|>=|<|<=|==|!=)\s*(\d+)', cond)
    if m and m.group(1) in known_vars:
        var, op, val = m.groups()
        smt_op = {
            ">=": "bvsge", ">": "bvsgt", "<=": "bvsle",
            "<": "bvslt", "==": "=", "!=": "distinct",
        }.get(op)
        if smt_op:
            return f"({smt_op} {var} (_ bv{val} {width}))"

    # Pattern: (int)X > N
    m = re.match(r'\(int\)\s*(\w+)\s*(>|>=|<|<=)\s*(\d+)', cond)
    if m and m.group(1) in known_vars:
        var, op, val = m.groups()
        smt_op = {">=": "bvsge", ">": "bvsgt", "<=": "bvsle", "<": "bvslt"}[op]
        return f"({smt_op} {var} (_ bv{val} {width}))"

    return None


def _parse_int(s: str) -> int:
    """Parse an integer from various formats."""
    s = s.strip()
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    try:
        return int(s)
    except ValueError:
        return 0


def prove_predicate_opaque(
    condition_expr: str,
    variables: list[str],
    *,
    width: int = 32,
    timeout_ms: int = 2000,
) -> dict[str, Any]:
    """Prove whether a branch condition is an opaque predicate.

    Tests both branches: if one is UNSAT, the condition is always
    true or always false (opaque).

    Args:
        condition_expr: The if-condition expression from pseudocode.
        variables: Free variable names in the condition.
        width: Bitvector width.
        timeout_ms: Solver timeout per query.

    Returns:
        Dict with opaque (bool), always_true/always_false, and proof.
    """
    smt_cond, decls, unsupported = _ir_translate_c_condition(
        condition_expr, variables, width,
    )
    if smt_cond is None:
        return {
            "opaque": False,
            "always_true": False,
            "always_false": False,
            "reason": f"Cannot encode condition: {condition_expr}",
            "unsupported_nodes": unsupported,
        }

    # Ensure every declared variable has a decl even when the IR path
    # only observed a subset (guarantees a valid ``get-value``).
    seen_names = {v for v in variables}
    have = {d.split()[1] for d in decls if d.startswith("(declare-fun ")}
    for v in variables:
        if v not in have:
            decls.append(ir_smt.declare_bitvec(v, width))
    del seen_names

    script_true, script_false = ir_smt.build_predicate_scripts(
        smt_cond, decls, variables, width,
    )
    result_true = solve_smtlib(script_true, timeout_ms=timeout_ms)
    result_false = solve_smtlib(script_false, timeout_ms=timeout_ms)

    can_be_true = result_true["result"] == "sat"
    can_be_false = result_false["result"] == "sat"

    if can_be_true and not can_be_false:
        return {
            "opaque": True,
            "always_true": True,
            "always_false": False,
            "condition": condition_expr,
            "reason": "Condition is ALWAYS TRUE -- false branch is dead code.",
            "time_ms": result_true["time_ms"] + result_false["time_ms"],
        }
    elif can_be_false and not can_be_true:
        return {
            "opaque": True,
            "always_true": False,
            "always_false": True,
            "condition": condition_expr,
            "reason": "Condition is ALWAYS FALSE -- true branch is dead code.",
            "time_ms": result_true["time_ms"] + result_false["time_ms"],
        }
    else:
        return {
            "opaque": False,
            "always_true": False,
            "always_false": False,
            "condition": condition_expr,
            "reason": "Genuine branch -- both paths are feasible.",
            "time_ms": result_true["time_ms"] + result_false["time_ms"],
        }


def prove_equivalence(
    expr_a: str,
    expr_b: str,
    variables: list[str],
    *,
    width: int = 32,
    timeout_ms: int = 3000,
) -> dict[str, Any]:
    """Prove whether two bitvector expressions are equivalent for all inputs.

    Asserts expr_a != expr_b. UNSAT means they are equivalent.

    Args:
        expr_a: First expression (complex/obfuscated).
        expr_b: Second expression (candidate simplification).
        variables: Free variable names.
        width: Bitvector width.
        timeout_ms: Solver timeout.

    Returns:
        Dict with equivalent (bool) and counterexample if not.
    """
    smt_a, decls_a, bad_a = _ir_translate_c_expr(expr_a, variables, width)
    smt_b, decls_b, bad_b = _ir_translate_c_expr(expr_b, variables, width)

    if smt_a is None or smt_b is None:
        return {
            "equivalent": None,
            "reason": f"Cannot encode: a={expr_a}, b={expr_b}",
            "unsupported_nodes": bad_a + bad_b,
        }

    decls = list(dict.fromkeys(decls_a + decls_b))
    have = {d.split()[1] for d in decls if d.startswith("(declare-fun ")}
    for v in variables:
        if v not in have:
            decls.append(ir_smt.declare_bitvec(v, width))

    script = ir_smt.build_equivalence_script(smt_a, smt_b, decls, variables)
    result = solve_smtlib(script, timeout_ms=timeout_ms)

    if result["result"] == "unsat":
        return {
            "equivalent": True,
            "expr_a": expr_a,
            "expr_b": expr_b,
            "reason": "Proven equivalent for ALL inputs (UNSAT on inequality).",
            "time_ms": result["time_ms"],
        }
    elif result["result"] == "sat":
        return {
            "equivalent": False,
            "expr_a": expr_a,
            "expr_b": expr_b,
            "counterexample": result["model"],
            "reason": "NOT equivalent -- counterexample found.",
            "time_ms": result["time_ms"],
        }
    else:
        return {
            "equivalent": None,
            "reason": f"Solver returned: {result['result']}",
            "time_ms": result["time_ms"],
        }


def simplify_expression(
    obfuscated_expr: str,
    variables: list[str],
    *,
    width: int = 32,
    timeout_ms: int = 5000,
) -> dict[str, Any]:
    """Attempt to simplify an obfuscated expression by trying candidate forms.

    Generates candidate simplifications and proves equivalence for each.
    Returns the simplest equivalent form found.

    Args:
        obfuscated_expr: The complex expression to simplify.
        variables: Free variable names in the expression.
        width: Bitvector width.
        timeout_ms: Total timeout budget across all candidates.

    Returns:
        Dict with simplified expression (or original if no simplification found).
    """
    candidates = _generate_candidates(obfuscated_expr, variables, width)
    per_candidate_ms = max(500, timeout_ms // max(len(candidates), 1))

    for candidate in candidates:
        result = prove_equivalence(
            obfuscated_expr, candidate, variables,
            width=width, timeout_ms=per_candidate_ms,
        )
        if result.get("equivalent"):
            return {
                "simplified": True,
                "original": obfuscated_expr,
                "result": candidate,
                "proven_equivalent": True,
                "candidates_tried": candidates.index(candidate) + 1,
                "total_candidates": len(candidates),
                "time_ms": result["time_ms"],
            }

    return {
        "simplified": False,
        "original": obfuscated_expr,
        "result": obfuscated_expr,
        "proven_equivalent": False,
        "candidates_tried": len(candidates),
        "total_candidates": len(candidates),
        "reason": "No equivalent simplification found among candidates.",
    }


def _generate_candidates(expr: str, variables: list[str], width: int) -> list[str]:
    """Generate candidate simplifications for an obfuscated expression."""
    candidates: list[str] = []

    # For each variable, try identity (the expression might just BE the variable)
    for v in variables:
        candidates.append(v)

    # Linear forms: a*x + b for small constants
    for v in variables[:2]:
        for a in [1, 2, 3, 4, -1, -2]:
            for b in [0, 1, -1, 2, -2]:
                if a == 1 and b == 0:
                    continue  # already covered by identity
                a_val = a & ((1 << width) - 1)
                b_val = b & ((1 << width) - 1)
                term = (
                    f"(bvadd (bvmul (_ bv{a_val} {width}) {v})"
                    f" (_ bv{b_val} {width}))"
                )
                candidates.append(term)

    # Bitwise forms
    for v in variables[:2]:
        candidates.append(f"(bvnot {v})")
        candidates.append(f"(bvneg {v})")
        for mask in [0xFF, 0xFFFF, 0xFFFFFF00]:
            candidates.append(f"(bvand {v} (_ bv{mask} {width}))")
            candidates.append(f"(bvor {v} (_ bv{mask} {width}))")
            candidates.append(f"(bvxor {v} (_ bv{mask} {width}))")

    # Two-variable forms
    if len(variables) >= 2:
        a, b = variables[0], variables[1]
        candidates.extend([
            f"(bvadd {a} {b})",
            f"(bvsub {a} {b})",
            f"(bvxor {a} {b})",
            f"(bvand {a} {b})",
            f"(bvor {a} {b})",
            f"(bvmul {a} {b})",
        ])

    # Constants
    for c in [0, 1, -1]:
        candidates.append(f"(_ bv{c & ((1 << width) - 1)} {width})")

    return candidates


def _condition_to_smt(condition: str, variables: list[str], width: int) -> str | None:
    """Convert a C-like condition to SMT-LIB boolean expression (best-effort)."""
    c = condition.strip()

    # x * x % 2 == 0 (always true)
    m = re.match(r"(\w+)\s*\*\s*\s*%\s*2\s*==\s*0", c)
    if m and m.group(1) in variables:
        v = m.group(1)
        prod = f"(bvmul {v} {v})"
        two = f"(_ bv2 {width})"
        return f"(= (bvurem {prod} {two}) (_ bv0 {width}))"

    # (x | 1) != 0 (always true for any width >= 1)
    m = re.match(r"\(\s*(\w+)\s*\|\s*1\s*\)\s*!=\s*0", c)
    if m and m.group(1) in variables:
        v = m.group(1)
        return f"(not (= (bvor {v} (_ bv1 {width})) (_ bv0 {width})))"

    # x * (x + 1) % 2 == 0 (always true -- product of consecutive)
    m = re.match(r"(\w+)\s*\*\s*\(\s*\s*\+\s*1\s*\)\s*%\s*2\s*==\s*0", c)
    if m and m.group(1) in variables:
        v = m.group(1)
        one = f"(_ bv1 {width})"
        two = f"(_ bv2 {width})"
        prod = f"(bvmul {v} (bvadd {v} {one}))"
        return f"(= (bvurem {prod} {two}) (_ bv0 {width}))"

    # Simple comparison: x > N, x == N, x != N
    m = re.match(r"(\w+)\s*(>|>=|<|<=|==|!=)\s*(\d+)", c)
    if m and m.group(1) in variables:
        v, op, val = m.group(1), m.group(2), int(m.group(3))
        ops = {">":"bvsgt", ">=":"bvsge", "<":"bvslt", "<=":"bvsle", "==":"=", "!=":"distinct"}
        smt_op = ops.get(op)
        if smt_op:
            return f"({smt_op} {v} (_ bv{val & ((1<<width)-1)} {width}))"

    return None


def _expr_to_smt(expr: str, variables: list[str], width: int) -> str | None:
    """Convert a C-like expression to SMT-LIB bitvector term (best-effort).

    Handles:
    - Variable references (v in variables → v directly)
    - Already-SMT expressions (starts with '(' → pass through)
    - Simple arithmetic: x + y, x - y, x * y, x ^ y, x & y, x | y
    - Constants: 0x..., decimal
    """
    e = expr.strip()

    # Already SMT-LIB
    if e.startswith("("):
        return e

    # Single variable
    if e in variables:
        return e

    # Constant
    if e.startswith("0x"):
        val = int(e, 16) & ((1 << width) - 1)
        return f"(_ bv{val} {width})"
    if e.isdigit() or (e.startswith("-") and e[1:].isdigit()):
        val = int(e) & ((1 << width) - 1)
        return f"(_ bv{val} {width})"

    # Binary operation: x OP y
    ops = {
        "+": "bvadd", "-": "bvsub", "*": "bvmul",
        "^": "bvxor", "&": "bvand", "|": "bvor",
    }
    for op_char, smt_name in ops.items():
        if op_char in e:
            parts = e.split(op_char, 1)
            left = _expr_to_smt(parts[0].strip(), variables, width)
            right = _expr_to_smt(parts[1].strip(), variables, width)
            if left and right:
                return f"({smt_name} {left} {right})"

    # ~x (bitwise not)
    if e.startswith("~") and e[1:].strip() in variables:
        return f"(bvnot {e[1:].strip()})"

    return None


def prove_bounds_sufficient(
    assess_result: dict[str, Any],
    *,
    width: int = 32,
    timeout_ms: int = 5000,
) -> dict[str, Any]:
    """Prove whether ALL validation gates together prevent overflow/underflow.

    Encodes all gates as constraints and checks if ANY dangerous condition
    (overflow, negative size, excessive allocation) is still satisfiable.

    Args:
        assess_result: Output from assess_exploitability.
        width: Bitvector width.
        timeout_ms: Solver timeout.

    Returns:
        Dict with sufficient (bool) -- True means gates prevent ALL bad inputs.
    """
    if not assess_result.get("sink_found"):
        return {
            "sufficient": None,
            "verdict": "not_applicable",
            "proof_coverage": _empty_coverage(),
        }

    gates = assess_result.get("validation_gates", [])
    if not gates:
        return {
            "sufficient": False,
            "verdict": "no_gates",
            "reason": "No validation gates found -- input is unchecked.",
            "proof_coverage": _empty_coverage(),
        }

    sink_expr = assess_result.get("sink_expression", "")
    chain = assess_result.get("assignment_chain", [])

    # Collect all variables
    all_vars: set[str] = set()
    for gate in gates:
        for m in re.finditer(r"\b(v\d+|a\d+)\b", gate.get("condition", "")):
            all_vars.add(m.group(1))
    for item in chain:
        for m in re.finditer(r"\b(v\d+|a\d+)\b", item.get("rhs", "")):
            all_vars.add(m.group(1))

    if not all_vars:
        return {
            "sufficient": None,
            "verdict": "cannot_encode",
            "reason": "No variables found.",
            "proof_coverage": _empty_coverage(gates_total=len(gates)),
        }

    # Build script: declare vars, assert all gates, ask if bad condition possible
    lines = ["; Bounds sufficiency proof"]
    for v in sorted(all_vars):
        lines.append(f"(declare-const {v} (_ BitVec {width}))")
    lines.append("")

    # Assert all gates and track structural coverage
    gates_encoded = 0
    unsupported_nodes: list[str] = []
    for gate in gates:
        cond = gate.get("condition", "")
        smt = _gate_to_smt(cond, gate.get("gate_type", ""), all_vars, width)
        if smt:
            lines.append(f"; Gate: {cond[:50]}")
            lines.append(f"(assert (not {smt}))")
            gates_encoded += 1
        else:
            unsupported_nodes.append(cond)

    proof_coverage = _build_proof_coverage(
        gates_encoded=gates_encoded,
        gates_total=len(gates),
        unsupported_nodes=unsupported_nodes,
    )

    if gates_encoded == 0:
        return {
            "sufficient": None,
            "verdict": "cannot_encode",
            "reason": "Could not encode any gates as SMT constraints.",
            "gates_encoded": gates_encoded,
            "proof_coverage": proof_coverage,
        }

    # Assert dangerous condition: size is negative or excessively large
    # (a signed 32-bit value > 0x40000000 or < 0 is suspicious for a size)
    lines.append("")
    lines.append("; Can the size be dangerously large despite gates?")
    # Find the size variable (from sink expression)
    size_vars = re.findall(r"\b(v\d+|a\d+|Size)\b", sink_expr)
    if size_vars:
        sv = size_vars[0]
        if sv not in all_vars:
            lines.append(f"(declare-const {sv} (_ BitVec {width}))")
        # Dangerous = signed negative or > 0x40000000
        lines.append(f"(assert (or (bvslt {sv} (_ bv0 {width})) (bvsgt {sv} (_ bv1073741824 {width}))))")
    else:
        # Fallback: just check if any variable can be very large
        first_var = sorted(all_vars)[0]
        lines.append(f"(assert (bvsgt {first_var} (_ bv1073741824 {width})))")

    lines.append("")
    lines.append("(check-sat)")
    witness_vars = " ".join(sorted(all_vars))
    lines.append(f"(get-value ({witness_vars}))")

    script = "\n".join(lines)
    result = solve_smtlib(script, timeout_ms=timeout_ms)

    if result["result"] == "unsat":
        verdict_dict: dict[str, Any] = {
            "sufficient": True,
            "verdict": "proven_sufficient",
            "reason": "Gates prevent ALL dangerous values. Bounds are mathematically sufficient.",
            "gates_encoded": gates_encoded,
            "time_ms": result["time_ms"],
        }
        _apply_coverage_caveat(verdict_dict, proof_coverage)
        verdict_dict["proof_coverage"] = proof_coverage
        return verdict_dict
    elif result["result"] == "sat":
        return {
            "sufficient": False,
            "verdict": "insufficient",
            "reason": "Dangerous value IS possible despite gates.",
            "witness": result["model"],
            "gates_encoded": gates_encoded,
            "time_ms": result["time_ms"],
            "proof_coverage": proof_coverage,
        }
    else:
        return {
            "sufficient": None,
            "verdict": "inconclusive",
            "reason": f"Solver: {result['result']}",
            "time_ms": result["time_ms"],
            "proof_coverage": proof_coverage,
        }



def _build_proof_coverage(
    *,
    gates_encoded: int,
    gates_total: int,
    unsupported_nodes: list[str],
) -> dict[str, Any]:
    """Build the ``proof_coverage`` block returned with proof results.

    Args:
        gates_encoded: Gates that produced a non-None SMT constraint.
        gates_total: Total number of gates passed to the encoder.
        unsupported_nodes: Identifiers of gates/nodes that could not be
            encoded structurally.

    Returns:
        Dict with ``gates_encoded``, ``gates_total``, integer
        ``coverage_pct`` (100 when ``gates_total == 0``), and
        ``unsupported_nodes``.
    """
    if gates_total <= 0:
        coverage_pct = 100
    else:
        coverage_pct = int(100 * gates_encoded / gates_total)
    return {
        "gates_encoded": gates_encoded,
        "gates_total": gates_total,
        "coverage_pct": coverage_pct,
        "unsupported_nodes": list(unsupported_nodes),
    }


def _empty_coverage(*, gates_total: int = 0) -> dict[str, Any]:
    """Return a degenerate coverage block for early-exit proof paths."""
    return _build_proof_coverage(
        gates_encoded=0,
        gates_total=gates_total,
        unsupported_nodes=[],
    )


def _apply_coverage_caveat(
    verdict_dict: dict[str, Any],
    proof_coverage: dict[str, Any],
) -> None:
    """Downgrade a "safe" verdict when gate coverage is incomplete.

    When ``coverage_pct < 100`` and the original verdict is one of the
    "code is safe" outcomes (``proven_defended`` / ``proven_sufficient``
    / ``proven_safe``), the verdict is rewritten to ``proven_with_caveats``
    and a ``caveat`` field describing how many gates failed to encode is
    inserted. Mutates ``verdict_dict`` in place.
    """
    if proof_coverage["coverage_pct"] >= 100:
        return
    safe_verdicts = {"proven_defended", "proven_sufficient", "proven_safe"}
    if verdict_dict.get("verdict") not in safe_verdicts:
        return
    missing = proof_coverage["gates_total"] - proof_coverage["gates_encoded"]
    verdict_dict["verdict"] = "proven_with_caveats"
    verdict_dict["caveat"] = (
        f"{missing} of {proof_coverage['gates_total']} gates could not be encoded"
    )
