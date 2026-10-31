"""Regression guard: the seven formerly-unsupported tools are real now.

``query_ctree``, ``hexrays_warnings``, ``def_use``, ``value_ranges``,
``interprocedural_taint``, ``constrained_reachability`` and
``detect_protocol_state_machine`` used to return an ``unsupported``
envelope because the kuna backend has no Hex-Rays microcode/CTree. They
are now implemented on angr (``reverser_belt_mcp.angr_analysis``). This
test runs the engine directly on a real system binary and asserts each
tool produces a structured ``ready``/``error`` result and never the old
``unsupported`` envelope.

The run is opt-in: it needs angr importable and a small PE on disk
(``where.exe`` from System32). Both guards skip cleanly when absent so
non-Windows / angr-less environments stay green.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

angr = pytest.importorskip("angr")

_WHERE = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "where.exe"

pytestmark = pytest.mark.skipif(
    not _WHERE.exists(), reason="requires where.exe (System32) for a real PE",
)


def _first_function_va() -> int:
    proj = angr.Project(str(_WHERE), auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=True)
    candidates = [
        f for f in cfg.functions.values()
        if not f.is_plt and not f.is_simprocedure and (f.size or 0) > 120
    ]
    assert candidates, "expected at least one sizable function in where.exe"
    return candidates[0].addr


def _assert_not_unsupported(result: dict) -> None:
    assert isinstance(result, dict)
    assert result.get("status") in ("ready", "error"), result
    # The retired envelope set status="unsupported" and carried these keys.
    assert result.get("status") != "unsupported"
    assert "unsupported_reason" not in result
    assert result.get("engine", "").startswith("angr") or result["status"] == "error"


def test_value_ranges_is_real() -> None:
    from reverser_belt_mcp import angr_analysis as a

    r = a.value_ranges(str(_WHERE), _first_function_va())
    _assert_not_unsupported(r)
    assert r["status"] == "ready"
    assert r["register_count"] >= 1
    assert isinstance(r["ranges"], list)


def test_def_use_is_real() -> None:
    from reverser_belt_mcp import angr_analysis as a

    r = a.def_use(str(_WHERE), _first_function_va())
    _assert_not_unsupported(r)
    assert r["status"] == "ready"
    assert r["chain_count"] >= 1
    assert isinstance(r["chains"], list)


def test_query_ctree_is_real() -> None:
    from reverser_belt_mcp import angr_analysis as a

    r = a.query_ctree(str(_WHERE), _first_function_va())
    _assert_not_unsupported(r)
    assert r["status"] == "ready"
    assert "matches" in r
    assert r["engine"] == "angr.Decompiler"


def test_hexrays_warnings_is_real() -> None:
    from reverser_belt_mcp import angr_analysis as a

    r = a.hexrays_warnings(str(_WHERE), _first_function_va())
    _assert_not_unsupported(r)
    assert r["status"] == "ready"
    assert "warnings" in r
    assert isinstance(r["warning_count"], int)


def test_detect_protocol_state_machine_is_real() -> None:
    from reverser_belt_mcp import angr_analysis as a

    r = a.detect_protocol_state_machine(str(_WHERE), _first_function_va())
    _assert_not_unsupported(r)
    assert r["status"] == "ready"
    assert isinstance(r["is_state_machine"], bool)


def test_interprocedural_taint_resolves_sink() -> None:
    from reverser_belt_mcp import angr_analysis as a

    # A missing sink is a real, structured error -- not an unsupported stub.
    r = a.interprocedural_taint(str(_WHERE), "definitely_absent_sink_fn", 0)
    assert isinstance(r, dict)
    assert r["status"] == "error"
    assert "not found" in r["error"]


def test_constrained_reachability_is_real() -> None:
    from reverser_belt_mcp import angr_analysis as a

    va = _first_function_va()
    r = a.constrained_reachability(str(_WHERE), va, f"0x{va + 0x20:x}", timeout_seconds=15)
    _assert_not_unsupported(r)
    assert r["status"] == "ready"
    assert r["verdict"] in ("feasible", "infeasible_or_timeout")
    assert "constraints_applied" in r
