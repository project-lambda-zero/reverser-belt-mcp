# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ida_headless_mcp.function_index import build_function_index_from_kuna, FunctionIndex
from ida_headless_mcp.kuna_backend import KunaCLI
from ida_headless_mcp.lief_backend import LiefBackend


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
