# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.cache_generator import generate_cache
from reverser_belt_mcp.cache_reader import CacheReader
from reverser_belt_mcp.kuna_backend import KunaCLI
from reverser_belt_mcp.lief_backend import LiefBackend


@pytest.fixture
def custom_tmp_dir():
    """Custom temp directory fixture to avoid Windows pytest temp permission issues."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@patch("pathlib.Path.is_file", return_value=True)
def test_generate_cache_success(_mock_is_file, custom_tmp_dir):
    """Test successful cache generation and verification with CacheReader."""
    sha256 = "a" * 64
    binary_path = "dummy.exe"

    # Setup mock KunaCLI
    kuna_cli = MagicMock(spec=KunaCLI)
    kuna_cli.functions.return_value = {
        "binary": binary_path,
        "count": 2,
        "functions": [
            {"name": "sub_1000", "address": 0x1000},
            {"name": "sub_2000", "address": 0x2000},
        ],
    }
    kuna_cli.decompile_all.return_value = {
        "binary": binary_path,
        "count": 2,
        "functions": [
            {
                "name": "sub_1000",
                "address": 0x1000,
                "address_hex": "0x1000",
                "code": "void sub_1000() {\n    // func 1\n}",
            },
            {
                "name": "sub_2000",
                "address": 0x2000,
                "address_hex": "0x2000",
                "code": "void sub_2000() {\n    // func 2\n}",
            },
        ],
    }

    # Setup mock LiefBackend
    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = []
    lief_backend.get_segments.return_value = [
        {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x2000},
    ]

    # Call-edge enrichment (miasm) needs a real binary; stub it empty so the
    # test exercises generate_cache's index-writing contract on a synthetic path.
    with patch("reverser_belt_mcp.function_index.build_call_edges", return_value={}):
        # Run cache generator
        generate_cache(
            binary_path=binary_path,
            cache_dir=custom_tmp_dir,
            sha256=sha256,
            kuna_cli=kuna_cli,
            lief_backend=lief_backend,
        )

    # generate_cache writes only the function index. Per-function pseudocode is
    # filled lazily by the worker on demand, so no decompile files are
    # pre-populated (that eager pass is what hung the worker on large images).
    sha_dir = custom_tmp_dir / sha256
    assert sha_dir.is_dir()
    assert (sha_dir / "index.json").is_file()
    assert (sha_dir / "decompile").is_dir()
    assert list((sha_dir / "decompile").iterdir()) == []

    # index.json is a bare JSON list that every existing reader understands.
    reader = CacheReader(custom_tmp_dir)
    index_data = reader.load_index(sha256)
    assert index_data is not None
    assert len(index_data) == 2
    assert index_data[0]["name"] == "sub_1000"
    assert index_data[0]["address"] == "0x1000"
    assert index_data[1]["name"] == "sub_2000"
    assert index_data[1]["address"] == "0x2000"


@patch("pathlib.Path.is_file", return_value=True)
def test_generate_cache_enrichment_failure_is_non_fatal(_mock_is_file, custom_tmp_dir):
    """A failing enrichment pass must not abort cache generation. The index is
    still written from the inventory so the build never hangs and the function
    set is never lost."""
    sha256 = "b" * 64
    binary_path = "dummy.exe"

    kuna_cli = MagicMock(spec=KunaCLI)
    kuna_cli.functions.return_value = {
        "binary": binary_path,
        "count": 1,
        "functions": [{"name": "sub_1000", "address": 0x1000}],
    }
    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = []
    lief_backend.get_segments.return_value = [
        {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x1000},
    ]

    # Call-edge enrichment raises; generate_cache must still write the index
    # from the inventory rather than abort or hang.
    with patch(
        "reverser_belt_mcp.function_index.build_call_edges",
        side_effect=RuntimeError("miasm edge build failed"),
    ):
        generate_cache(
            binary_path=binary_path,
            cache_dir=custom_tmp_dir,
            sha256=sha256,
            kuna_cli=kuna_cli,
            lief_backend=lief_backend,
        )

    sha_dir = custom_tmp_dir / sha256
    assert (sha_dir / "index.json").is_file()
    reader = CacheReader(custom_tmp_dir)
    index_data = reader.load_index(sha256)
    assert index_data is not None
    assert len(index_data) == 1
    assert index_data[0]["name"] == "sub_1000"
    # Inventory-only: no call edges were recovered.
    assert index_data[0]["callees"] == []
    assert index_data[0]["callers"] == []
