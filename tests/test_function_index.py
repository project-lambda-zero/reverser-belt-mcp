# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.function_index import (
    build_function_index_from_kuna,
    FunctionIndex,
    FunctionIndexEntry,
    _INVENTORY_TIMEOUT_S,
)
from reverser_belt_mcp.kuna_backend import KunaCLI
from reverser_belt_mcp.lief_backend import LiefBackend


def _entry(address, name, *, callers=(), callees=()):
    """Build a minimal FunctionIndexEntry for round-trip tests."""
    return FunctionIndexEntry(
        address=address,
        name=name,
        size_bytes=0,
        cyclomatic_complexity=0,
        is_thunk=False,
        is_library=False,
        callers=tuple(callers),
        callees=tuple(callees),
        string_refs=(),
    )


@patch("pathlib.Path.is_file", return_value=False)
def test_build_function_index_missing_binary(mock_is_file):
    kuna_cli = MagicMock(spec=KunaCLI)
    lief_backend = MagicMock(spec=LiefBackend)
    with pytest.raises(FileNotFoundError):
        build_function_index_from_kuna("missing.exe", kuna_cli, lief_backend)


@patch("pathlib.Path.is_file", return_value=True)
def test_build_function_index_from_kuna_success(mock_is_file):
    kuna_cli = MagicMock(spec=KunaCLI)
    kuna_cli.functions.return_value = {
        "binary": "dummy.exe",
        "count": 4,
        "functions": [
            {"name": "sub_1000", "address": 0x1000},
            {"name": "j_strlen", "address": 0x1050},
            {"name": "sub_2000", "address": 0x2000},
            {"name": "strlen", "address": 0x2050},
        ],
    }

    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = [
        {"dll": "kernel32.dll", "name": "strlen", "address": 0x3000, "ordinal": 0}
    ]
    lief_backend.get_segments.return_value = [
        {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x1000},
        {"name": ".data", "virtual_address": 0x2000, "virtual_size": 0x1000},
    ]

    index = build_function_index_from_kuna("dummy.exe", kuna_cli, lief_backend)

    assert isinstance(index, FunctionIndex)
    assert len(index.entries) == 4

    # 1. sub_1000
    e1 = index.entries[0]
    assert e1.address == 0x1000
    assert e1.name == "sub_1000"
    # size is next function (0x1050) - current (0x1000) = 0x50
    assert e1.size_bytes == 0x50
    assert e1.is_thunk is False
    assert e1.is_library is False

    # 2. j_strlen
    e2 = index.entries[1]
    assert e2.address == 0x1050
    assert e2.name == "j_strlen"
    # next function is 0x2000, but segment limit is 0x2000. So size is 0x2000 - 0x1050 = 0xfb0
    assert e2.size_bytes == 0xfb0
    assert e2.is_thunk is True
    assert e2.is_library is True

    # 3. sub_2000
    e3 = index.entries[2]
    assert e3.address == 0x2000
    assert e3.name == "sub_2000"
    # next function is 0x2050 - 0x2000 = 0x50
    assert e3.size_bytes == 0x50
    assert e3.is_thunk is False
    assert e3.is_library is False

    # 4. strlen
    e4 = index.entries[3]
    assert e4.address == 0x2050
    assert e4.name == "strlen"
    # last function. Segment limit is 0x3000. Size is 0x3000 - 0x2050 = 0xfb0
    assert e4.size_bytes == 0xfb0
    assert e4.is_thunk is False
    # matches import name 'strlen'
    assert e4.is_library is True


def test_build_function_index_edges_from_real_binary():
    """The miasm enrichment pass populates callees, inverts to callers, and
    surfaces string refs when built against a real on-disk PE. Exercises the
    same code path as production; the mock-based decompile-relations test
    was retired with the kuna decompile-all enrichment path."""
    from reverser_belt_mcp.kuna_backend import KunaCLI as _RealKuna
    from reverser_belt_mcp.lief_backend import LiefBackend as _RealLief

    small = Path(__file__).resolve().parents[1] / "test_binaries" / "test_protocol.exe"
    if not small.exists():
        pytest.skip(f"test binary missing: {small}")

    index = build_function_index_from_kuna(small, _RealKuna(), _RealLief())

    assert index.enriched is True
    assert len(index.entries) > 100
    by_name = {e.name: e for e in index.entries}
    with_callees = [e for e in index.entries if e.callees]
    assert len(with_callees) >= 50
    with_strings = [e for e in index.entries if e.string_refs]
    assert with_strings, "expected at least one function with string refs"

    # Callers are the exact inverse of callees for every intra-binary edge.
    for entry in with_callees:
        for callee_name in entry.callees:
            target = by_name.get(callee_name)
            if target is None:
                continue  # import symbol, no inventory row
            assert entry.name in target.callers


@patch("pathlib.Path.is_file", return_value=True)
def test_build_index_above_ceiling_skips_enrichment(mock_is_file):
    """Above the function-count ceiling the build indexes on the inventory
    alone: no whole-binary decompile, enriched=False, all functions present."""
    funcs = [{"name": f"sub_{0x1000 + i * 0x10:x}", "address": 0x1000 + i * 0x10}
             for i in range(50)]
    kuna_cli = MagicMock(spec=KunaCLI)
    kuna_cli.functions.return_value = {
        "binary": "big.dll", "count": len(funcs), "functions": funcs,
    }
    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = []
    lief_backend.get_segments.return_value = [
        {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x10000},
    ]

    with patch("reverser_belt_mcp.function_index.build_call_edges") as edges_mock:
        index = build_function_index_from_kuna(
            "big.dll", kuna_cli, lief_backend, enrich_max_functions=10
        )
        # Above the ceiling the builder never even attempts miasm extraction.
        edges_mock.assert_not_called()

    assert index.enriched is False
    assert len(index.entries) == len(funcs)
    kuna_cli.functions.assert_called_once()
    assert kuna_cli.functions.call_args.kwargs.get("timeout") == _INVENTORY_TIMEOUT_S


@patch("pathlib.Path.is_file", return_value=True)
def test_build_index_enrichment_failure_falls_back_to_inventory(mock_is_file):
    """If the miasm edge-extraction pass fails or the .text bytes cannot
    be loaded (mocked binary path), fall back to the inventory rather than
    dropping the function set. enriched=False communicates the empty edges."""
    funcs = [{"name": "sub_1000", "address": 0x1000},
             {"name": "sub_2000", "address": 0x2000}]
    kuna_cli = MagicMock(spec=KunaCLI)
    kuna_cli.functions.return_value = {
        "binary": "x.dll", "count": 2, "functions": funcs,
    }
    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = []
    lief_backend.get_segments.return_value = [
        {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x2000},
    ]

    # Force build_call_edges to raise; the builder must swallow it and
    # return an inventory-only index with enriched=False.
    with patch(
        "reverser_belt_mcp.function_index.build_call_edges",
        side_effect=RuntimeError("simulated miasm failure"),
    ):
        index = build_function_index_from_kuna("x.dll", kuna_cli, lief_backend)

    assert index.enriched is False
    assert {e.name for e in index.entries} == {"sub_1000", "sub_2000"}


def test_save_load_derives_enriched_flag():
    """enriched is never persisted; load derives it from the presence of any
    call edge, keeping index.json a bare entry list."""
    # tempfile.TemporaryDirectory avoids the Windows pytest tmp_path permission
    # issue the cache_generator suite also works around.
    import json as _json
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "index.json"

        inventory_only = FunctionIndex(
            entries=[_entry(0x1000, "sub_1000")], enriched=False
        )
        inventory_only.save(path)
        # A bare JSON list (no enriched key), so every existing reader works.
        assert isinstance(_json.loads(path.read_text(encoding="utf-8")), list)
        assert FunctionIndex.load(path).enriched is False

        with_edges = FunctionIndex(
            entries=[
                _entry(0x1000, "a", callees=["b"]),
                _entry(0x2000, "b", callers=["a"]),
            ],
            enriched=True,
        )
        with_edges.save(path)
        assert FunctionIndex.load(path).enriched is True
