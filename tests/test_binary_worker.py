# ruff: noqa: E402, I001
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.binary_worker import (
    _find_binary_path,
    _resolve,
    _build_session_stub,
    _handle_decompile,
    _handle_mutation,
)


@pytest.fixture
def custom_tmp_dir():
    """Custom temp directory fixture to avoid Windows pytest temp permission issues."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


def test_find_binary_path(custom_tmp_dir):
    workspace = custom_tmp_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)

    # Exclude analysis artifacts
    (workspace / "dummy.i64").touch()
    (workspace / "dummy.json").touch()

    # The actual binary
    binary = workspace / "test_binary.exe"
    binary.touch()

    resolved = _find_binary_path(custom_tmp_dir)
    assert resolved == binary


def test_resolve(custom_tmp_dir):
    # Hex address
    assert _resolve("0x1000", custom_tmp_dir) == 0x1000
    # Dec address
    assert _resolve("4096", custom_tmp_dir) == 4096

    # Setup index.json
    from reverser_belt_mcp.function_index import FunctionIndex, FunctionIndexEntry
    idx = FunctionIndex(entries=[
        FunctionIndexEntry(
            address=0x140001000,
            name="main",
            size_bytes=100,
            cyclomatic_complexity=2,
            is_thunk=False,
            is_library=False,
            callers=(),
            callees=(),
            string_refs=(),
        ),
        FunctionIndexEntry(
            address=0x140002000,
            name="helper",
            size_bytes=200,
            cyclomatic_complexity=3,
            is_thunk=False,
            is_library=False,
            callers=(),
            callees=(),
            string_refs=(),
        )
    ])
    idx.save(custom_tmp_dir / "index.json")

    assert _resolve("main", custom_tmp_dir) == 0x140001000
    assert _resolve("HELPER", custom_tmp_dir) == 0x140002000
    assert _resolve("nonexistent", custom_tmp_dir) is None


@patch("reverser_belt_mcp.lief_backend.LiefBackend.get_segments")
@patch("reverser_belt_mcp.lief_backend.LiefBackend.get_mitigations")
@patch("lief.parse")
def test_build_session_stub(mock_lief_parse, mock_get_mitigations, mock_get_segments, custom_tmp_dir):
    # Create workspace and dummy binary
    workspace = custom_tmp_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    binary = workspace / "dummy.exe"
    binary.touch()

    # Mock LIEF segments
    mock_get_segments.return_value = [
        {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x500, "permissions": 5}
    ]

    # Mock LIEF mitigations
    mock_get_mitigations.return_value = {
        "ASLR": True,
        "DEP/NX": True,
        "CFG": False,
        "SafeSEH": False,
        "Authenticode": False,
    }

    # Mock entrypoint check
    mock_binary = MagicMock()
    mock_binary.entrypoint = 0x1050
    mock_lief_parse.return_value = mock_binary

    # Create dummy index.json
    from reverser_belt_mcp.function_index import FunctionIndex, FunctionIndexEntry
    idx = FunctionIndex(entries=[
        FunctionIndexEntry(
            address=0x1000,
            name="main",
            size_bytes=100,
            cyclomatic_complexity=2,
            is_thunk=False,
            is_library=False,
            callers=(),
            callees=(),
            string_refs=(),
        )
    ])
    idx.save(custom_tmp_dir / "index.json")

    mgr = _build_session_stub(custom_tmp_dir)
    assert mgr is not None
    assert mgr._active_binary_id == f"b_{custom_tmp_dir.name[:12]}"

    rec = mgr._records[mgr._active_binary_id]
    assert rec.function_count == 1
    assert rec.segment_count == 1
    assert rec.sections[0]["name"] == ".text"
    assert rec.mitigations["ASLR"] is True
    assert rec.mitigations["has_entry"] is True


@patch("reverser_belt_mcp.kuna_backend.KunaCLI.decompile_function")
def test_handle_decompile(mock_decompile_function, custom_tmp_dir):
    # Setup directories
    workspace = custom_tmp_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "dummy.exe").touch()

    decompile_dir = custom_tmp_dir / "decompile"
    decompile_dir.mkdir(parents=True, exist_ok=True)

    # Setup index.json
    from reverser_belt_mcp.function_index import FunctionIndex, FunctionIndexEntry
    idx = FunctionIndex(entries=[
        FunctionIndexEntry(
            address=0x1000,
            name="main",
            size_bytes=100,
            cyclomatic_complexity=2,
            is_thunk=False,
            is_library=False,
            callers=(),
            callees=(),
            string_refs=(),
        )
    ])
    idx.save(custom_tmp_dir / "index.json")

    mock_decompile_function.return_value = "void main() { return; }"

    req = {"target": "main", "max_lines": 100}
    from reverser_belt_mcp.mutations import Generation
    gen = Generation(custom_tmp_dir)

    _handle_decompile(req, decompile_dir, gen.read())

    # Check written file
    cache_file = decompile_dir / "0x1000.json"
    assert cache_file.exists()
    cached = json.loads(cache_file.read_text(encoding="utf-8"))
    assert cached["address"] == "0x1000"
    assert cached["name"] == "main"
    assert cached["pseudocode"] == "void main() { return; }"

    name_file = decompile_dir / "main.json"
    assert name_file.exists()


def test_handle_mutation(custom_tmp_dir):
    write_results_dir = custom_tmp_dir / "write_results"
    write_results_dir.mkdir(parents=True, exist_ok=True)

    decompile_dir = custom_tmp_dir / "decompile"
    decompile_dir.mkdir(parents=True, exist_ok=True)

    req = {"ticket_id": "test_ticket", "type": "rename_function"}
    from reverser_belt_mcp.mutations import Generation
    gen = Generation(custom_tmp_dir)

    _handle_mutation(req, custom_tmp_dir, gen, write_results_dir, decompile_dir)

    result_file = write_results_dir / "test_ticket.json"
    assert result_file.exists()
    result = json.loads(result_file.read_text(encoding="utf-8"))
    assert result["status"] == "error"
    assert "not supported" in result["error"]
