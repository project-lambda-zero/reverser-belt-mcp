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

    # Mock PEReader to prevent file access / fallback logic
    with patch("reverser_belt_mcp.function_index.PEReader") as mock_pe_reader_class:
        mock_pe = MagicMock()
        mock_pe.iter_strings.return_value = []
        mock_pe_reader_class.return_value = mock_pe

        # Run cache generator
        generate_cache(
            binary_path=binary_path,
            cache_dir=custom_tmp_dir,
            sha256=sha256,
            kuna_cli=kuna_cli,
            lief_backend=lief_backend,
        )

    # Verify directory structure
    sha_dir = custom_tmp_dir / sha256
    assert sha_dir.is_dir()
    assert (sha_dir / "index.json").is_file()
    assert (sha_dir / "decompile").is_dir()
    assert (sha_dir / "decompile" / "0x1000.json").is_file()
    assert (sha_dir / "decompile" / "sub_1000.json").is_file()
    assert (sha_dir / "decompile" / "0x2000.json").is_file()
    assert (sha_dir / "decompile" / "sub_2000.json").is_file()

    # Now verify CacheReader loads the emitted files cleanly
    reader = CacheReader(custom_tmp_dir)

    # 1. Load index
    index_data = reader.load_index(sha256)
    assert index_data is not None
    assert len(index_data) == 2
    assert index_data[0]["name"] == "sub_1000"
    assert index_data[0]["address"] == "0x1000"
    assert index_data[1]["name"] == "sub_2000"
    assert index_data[1]["address"] == "0x2000"

    # 2. Get decompile by exact address
    dec_addr_1 = reader.get_decompile(sha256, "0x1000")
    assert dec_addr_1 is not None
    assert dec_addr_1["name"] == "sub_1000"
    assert "void sub_1000()" in dec_addr_1["pseudocode"]
    assert dec_addr_1["status"] == "ready"

    # 3. Get decompile by exact name
    dec_name_1 = reader.get_decompile(sha256, "sub_1000")
    assert dec_name_1 is not None
    assert dec_name_1["address"] == "0x1000"
    assert "void sub_1000()" in dec_name_1["pseudocode"]

    # 4. Remove name-based decompile file to force name->address resolution via index
    (sha_dir / "decompile" / "sub_1000.json").unlink()

    dec_resolved = reader.get_decompile(sha256, "sub_1000")
    assert dec_resolved is not None
    assert dec_resolved["address"] == "0x1000"
    assert "void sub_1000()" in dec_resolved["pseudocode"]

    # 5. Check generation integration
    generation_info = reader.check_staleness(sha256, sha_dir / "index.json")
    assert generation_info["stale"] is False
    assert generation_info["generation"] == 0
    assert generation_info["cache_generation"] == 0


@patch("pathlib.Path.is_file", return_value=True)
def test_generate_cache_with_errors(_mock_is_file, custom_tmp_dir):
    """Test decompile-all error propagation during cache generation."""
    sha256 = "b" * 64
    binary_path = "dummy.exe"

    kuna_cli = MagicMock(spec=KunaCLI)
    kuna_cli.functions.return_value = {
        "binary": binary_path,
        "count": 1,
        "functions": [{"name": "sub_1000", "address": 0x1000}],
    }
    # decompile_all raises exception
    kuna_cli.decompile_all.side_effect = Exception("Subprocess timed out or failed")

    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = []
    lief_backend.get_segments.return_value = []

    with patch("reverser_belt_mcp.function_index.PEReader") as mock_pe_reader_class:
        mock_pe = MagicMock()
        mock_pe.iter_strings.return_value = []
        mock_pe_reader_class.return_value = mock_pe

        with pytest.raises(RuntimeError) as exc_info:
            generate_cache(
                binary_path=binary_path,
                cache_dir=custom_tmp_dir,
                sha256=sha256,
                kuna_cli=kuna_cli,
                lief_backend=lief_backend,
            )
        assert "Kuna decompile-all failed" in str(exc_info.value)


@patch("pathlib.Path.is_file", return_value=True)
def test_generate_cache_function_error_recovery(_mock_is_file, custom_tmp_dir):
    """Test that function-level decompile errors are saved correctly without aborting."""
    sha256 = "c" * 64
    binary_path = "dummy.exe"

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
                "code": "",
                "error": "Decompilation timed out",
            },
            {
                "name": "sub_2000",
                "address": 0x2000,
                "address_hex": "0x2000",
                "code": "void sub_2000() {}",
            },
        ],
    }

    lief_backend = MagicMock(spec=LiefBackend)
    lief_backend.get_imports.return_value = []
    lief_backend.get_segments.return_value = []

    with patch("reverser_belt_mcp.function_index.PEReader") as mock_pe_reader_class:
        mock_pe = MagicMock()
        mock_pe.iter_strings.return_value = []
        mock_pe_reader_class.return_value = mock_pe

        generate_cache(
            binary_path=binary_path,
            cache_dir=custom_tmp_dir,
            sha256=sha256,
            kuna_cli=kuna_cli,
            lief_backend=lief_backend,
        )

    # Verify both are written
    reader = CacheReader(custom_tmp_dir)

    # sub_1000 has error
    dec_1 = reader.get_decompile(sha256, "0x1000")
    assert dec_1 is not None
    assert dec_1["pseudocode"] is None
    assert "Decompilation timed out" in dec_1["error"]
    assert dec_1["status"] == "ready"

    # sub_2000 is ok
    dec_2 = reader.get_decompile(sha256, "0x2000")
    assert dec_2 is not None
    assert dec_2["pseudocode"] == "void sub_2000() {}"
    assert "error" not in dec_2
