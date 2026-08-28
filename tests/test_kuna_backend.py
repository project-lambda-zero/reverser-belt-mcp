# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.kuna_backend import KunaCLI, find_kuna_binary


# ---------------------------------------------------------------------------
# 1. find_kuna_binary Tests
# ---------------------------------------------------------------------------

def test_find_kuna_binary_env_direct_file():
    """Verify KUNA_BIN environment variable points to file directly."""
    with patch.dict(os.environ, {"KUNA_BIN": "C:/path/to/kuna.exe"}), \
         patch.object(Path, "is_dir", return_value=False):
        res = find_kuna_binary()
        assert res == Path("C:/path/to/kuna.exe")


def test_find_kuna_binary_env_directory_containing_exe():
    """Verify KUNA_BIN points to directory and locates the binary."""
    def mock_is_dir(self):
        return str(self) == "C:\\path\\to\\dir"

    def mock_is_file(self):
        return str(self) == "C:\\path\\to\\dir\\kuna.exe"

    with patch.dict(os.environ, {"KUNA_BIN": "C:/path/to/dir"}), \
         patch.object(Path, "is_dir", mock_is_dir), \
         patch.object(Path, "is_file", mock_is_file):
        res = find_kuna_binary()
        assert res == Path("C:/path/to/dir/kuna.exe")


def test_find_kuna_binary_shutil_which():
    """Verify shutil.which resolves binary location."""
    with patch.dict(os.environ, {}, clear=True), \
         patch("shutil.which", return_value="C:/system/kuna.exe"):
        res = find_kuna_binary()
        assert res == Path("C:/system/kuna.exe")


def test_find_kuna_binary_candidates():
    """Verify candidates paths are scanned if KUNA_BIN and PATH are empty."""
    def mock_is_file(self):
        return "release" in str(self)

    with patch.dict(os.environ, {}, clear=True), \
         patch("shutil.which", return_value=None), \
         patch.object(Path, "is_file", mock_is_file):
        res = find_kuna_binary()
        assert "release" in str(res)


def test_find_kuna_binary_fallback():
    """Verify fallback to default path when all lookup checks miss."""
    with patch.dict(os.environ, {}, clear=True), \
         patch("shutil.which", return_value=None), \
         patch.object(Path, "is_file", return_value=False):
        res = find_kuna_binary()
        assert res == Path("kuna")


# ---------------------------------------------------------------------------
# 2. KunaCLI Initialization
# ---------------------------------------------------------------------------

def test_kuna_cli_init_resolves_path():
    """Verify constructor resolves the decompiler path when omitted."""
    with patch("reverser_belt_mcp.kuna_backend.find_kuna_binary", return_value=Path("mock_kuna")):
        cli = KunaCLI()
        assert cli.kuna_path == Path("mock_kuna")


def test_kuna_cli_init_explicit_path():
    """Verify constructor accepts explicit decompiler path."""
    cli = KunaCLI("explicit_kuna")
    assert cli.kuna_path == Path("explicit_kuna")


# ---------------------------------------------------------------------------
# 3. KunaCLI.functions Tests
# ---------------------------------------------------------------------------

def test_functions_success():
    """Verify functions list is loaded and decoded from subprocess."""
    mock_data = {"count": 1, "functions": [{"name": "func1"}]}
    mock_result = MagicMock()
    mock_result.stdout = json.dumps(mock_data)

    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", return_value=mock_result) as mock_run:
        cli = KunaCLI("kuna_bin")
        res = cli.functions("target_bin")
        assert res == mock_data
        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        assert args[0] == ["kuna_bin", "functions", "target_bin", "--json"]
        assert kwargs["check"] is True


def test_functions_target_missing():
    """Verify target binary existence check raises FileNotFoundError."""
    with patch.object(Path, "exists", return_value=False):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(FileNotFoundError) as exc:
            cli.functions("missing_bin")
        assert "Target binary not found" in str(exc.value)


def test_functions_kuna_missing():
    """Verify decompiler binary existence check raises FileNotFoundError."""
    with patch.object(Path, "exists", side_effect=lambda: True), \
         patch.object(Path, "is_file", return_value=False):
        cli = KunaCLI("subdir/kuna_bin")
        with pytest.raises(FileNotFoundError) as exc:
            cli.functions("target_bin")
        assert "Kuna binary not found" in str(exc.value)


def test_functions_timeout():
    """Verify subprocess execution timeout propagation."""
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["kuna"], timeout=30)):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(subprocess.TimeoutExpired):
            cli.functions("target_bin")


def test_functions_non_zero_exit():
    """Verify process failure raises CalledProcessError."""
    err = subprocess.CalledProcessError(returncode=1, cmd=["kuna"])
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", side_effect=err):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(subprocess.CalledProcessError):
            cli.functions("target_bin")


def test_functions_bad_json():
    """Verify invalid JSON response raises JSONDecodeError."""
    mock_result = MagicMock()
    mock_result.stdout = "invalid json"
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", return_value=mock_result):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(json.JSONDecodeError):
            cli.functions("target_bin")


# ---------------------------------------------------------------------------
# 4. KunaCLI.decompile_all Tests
# ---------------------------------------------------------------------------

def test_decompile_all_success_simple():
    """Verify batch decompile invocation works under standard usage."""
    mock_data = {"functions": [{"name": "func1", "code": "void func1() {}"}]}
    mock_result = MagicMock()
    mock_result.stdout = json.dumps(mock_data)

    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", return_value=mock_result) as mock_run:
        cli = KunaCLI("kuna_bin")
        res = cli.decompile_all("target_bin", max_fn_seconds=10)
        assert res == mock_data
        args, kwargs = mock_run.call_args
        assert "decompile-all" in args[0]
        assert "--max-fn-seconds" in args[0]
        assert "10" in args[0]
        assert kwargs["timeout"] == 300


def test_decompile_all_custom_timeout():
    """Verify customized timeout values propagate to subprocess."""
    mock_result = MagicMock()
    mock_result.stdout = "{}"
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", return_value=mock_result) as mock_run:
        cli = KunaCLI("kuna_bin")
        cli.decompile_all("target_bin", timeout=45)
        _, kwargs = mock_run.call_args
        assert kwargs["timeout"] == 45


def test_decompile_all_filters():
    """Verify filtering parameters build CLI argument list properly."""
    mock_result = MagicMock()
    mock_result.stdout = "{}"
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", return_value=mock_result) as mock_run:
        cli = KunaCLI("kuna_bin")
        cli.decompile_all(
            "target_bin",
            functions=["func1", "func2"],
            addresses=[0x1000, "0x2000", "3000"]
        )
        args, _ = mock_run.call_args
        cmd = args[0]
        assert "--functions" in cmd
        assert "func1,func2" in cmd
        assert "0x1000" in cmd
        assert "0x2000" in cmd
        assert "0x3000" in cmd


def test_decompile_all_filter_single_str():
    """Verify single string filter parameters build CLI arguments list."""
    mock_result = MagicMock()
    mock_result.stdout = "{}"
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", return_value=mock_result) as mock_run:
        cli = KunaCLI("kuna_bin")
        cli.decompile_all("target_bin", functions="func_single", addresses="0x4000")
        args, _ = mock_run.call_args
        cmd = args[0]
        assert "func_single" in cmd
        assert "0x4000" in cmd


def test_decompile_all_errors():
    """Verify process failure propagates correct exceptions."""
    err = subprocess.CalledProcessError(returncode=1, cmd=["kuna"])
    with patch.object(Path, "exists", return_value=True), \
         patch.object(Path, "is_file", return_value=True), \
         patch("subprocess.run", side_effect=err):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(subprocess.CalledProcessError):
            cli.decompile_all("target_bin")


# ---------------------------------------------------------------------------
# 5. KunaCLI.decompile_function Tests
# ---------------------------------------------------------------------------

def test_decompile_function_success_code():
    """Verify single function decompilation extracts pseudocode."""
    mock_data = {
        "functions": [
            {
                "name": "func_target",
                "code": "void func_target() {\n    // code\n}",
                "error": None
            }
        ]
    }
    with patch.object(KunaCLI, "decompile_all", return_value=mock_data) as mock_decomp_all:
        cli = KunaCLI("kuna_bin")
        res = cli.decompile_function("target_bin", "func_target")
        assert "void func_target()" in res
        mock_decomp_all.assert_called_once_with(
            "target_bin",
            max_fn_seconds=30,
            timeout=60,
            functions=["func_target"],
            addresses=None
        )


def test_decompile_function_by_hex_address():
    """Verify single function decompile accepts hex address inputs."""
    mock_data = {
        "functions": [
            {
                "name": "sub_1000",
                "code": "void sub_1000() {}",
                "error": None
            }
        ]
    }
    with patch.object(KunaCLI, "decompile_all", return_value=mock_data) as mock_decomp_all:
        cli = KunaCLI("kuna_bin")
        res = cli.decompile_function("target_bin", "0x1000")
        assert "void sub_1000()" in res
        mock_decomp_all.assert_called_once_with(
            "target_bin",
            max_fn_seconds=30,
            timeout=60,
            functions=None,
            addresses=["0x1000"]
        )


def test_decompile_function_by_int_address():
    """Verify single function decompile accepts integer address inputs."""
    mock_data = {
        "functions": [
            {
                "name": "sub_4096",
                "code": "void sub_4096() {}",
                "error": None
            }
        ]
    }
    with patch.object(KunaCLI, "decompile_all", return_value=mock_data) as mock_decomp_all:
        cli = KunaCLI("kuna_bin")
        res = cli.decompile_function("target_bin", 4096)
        assert "void sub_4096()" in res
        mock_decomp_all.assert_called_once_with(
            "target_bin",
            max_fn_seconds=30,
            timeout=60,
            functions=None,
            addresses=[4096]
        )


def test_decompile_function_by_decimal_string_address():
    """Verify single function decompile parses decimal string addresses."""
    mock_data = {
        "functions": [
            {
                "name": "sub_4096",
                "code": "void sub_4096() {}",
                "error": None
            }
        ]
    }
    with patch.object(KunaCLI, "decompile_all", return_value=mock_data) as mock_decomp_all:
        cli = KunaCLI("kuna_bin")
        res = cli.decompile_function("target_bin", "4096")
        assert "void sub_4096()" in res
        mock_decomp_all.assert_called_once_with(
            "target_bin",
            max_fn_seconds=30,
            timeout=60,
            functions=None,
            addresses=["0x1000"]
        )


def test_decompile_function_not_found():
    """Verify function absent raises ValueError."""
    mock_data = {"functions": []}
    with patch.object(KunaCLI, "decompile_all", return_value=mock_data):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(ValueError) as exc:
            cli.decompile_function("target_bin", "missing_func")
        assert "Function not found" in str(exc.value)


def test_decompile_function_error_raised():
    """Verify decompiler error raises RuntimeError."""
    mock_data = {
        "functions": [
            {
                "name": "failed_func",
                "code": None,
                "error": "Decompilation timeout"
            }
        ]
    }
    with patch.object(KunaCLI, "decompile_all", return_value=mock_data):
        cli = KunaCLI("kuna_bin")
        with pytest.raises(RuntimeError) as exc:
            cli.decompile_function("target_bin", "failed_func")
        assert "Decompilation failed for failed_func" in str(exc.value)
