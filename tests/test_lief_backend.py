# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import lief
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.lief_backend import LiefBackend


# ---------------------------------------------------------------------------
# Mock Binaries utilizing subclass property override
# ---------------------------------------------------------------------------

class MockPEBinary(lief.PE.Binary):
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, f"_{k}", v)

    @property
    def optional_header(self):
        return getattr(self, "_optional_header", None)

    @property
    def imports(self):
        return getattr(self, "_imports", [])

    @property
    def has_exports(self):
        return getattr(self, "_has_exports", False)

    def get_export(self):
        return getattr(self, "_export", None)

    @property
    def sections(self):
        return getattr(self, "_sections", [])

    @property
    def header(self):
        return getattr(self, "_header", None)

    @property
    def has_configuration(self):
        return getattr(self, "_has_configuration", False)

    @property
    def load_configuration(self):
        return getattr(self, "_load_configuration", None)

    @property
    def has_signatures(self):
        return getattr(self, "_has_signatures", False)


class MockELFBinary(lief.ELF.Binary):
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, f"_{k}", v)

    @property
    def relocations(self):
        return getattr(self, "_relocations", [])

    @property
    def imported_symbols(self):
        return getattr(self, "_imported_symbols", [])

    @property
    def exported_symbols(self):
        return getattr(self, "_exported_symbols", [])

    @property
    def sections(self):
        return getattr(self, "_sections", [])

    @property
    def is_pie(self):
        return getattr(self, "_is_pie", False)

    @property
    def has_nx(self):
        return getattr(self, "_has_nx", False)


# ---------------------------------------------------------------------------
# PE Backend Tests
# ---------------------------------------------------------------------------

@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_imports_pe(mock_parse, mock_is_file):
    mock_opt_header = MagicMock()
    mock_opt_header.imagebase = 0x400000

    # Mock entry 1 (standard import)
    entry1 = MagicMock()
    entry1.is_ordinal = False
    entry1.name = "CreateFileW"
    entry1.iat_address = 0x1000
    entry1.ordinal = 0

    # Mock entry 2 (ordinal import)
    entry2 = MagicMock()
    entry2.is_ordinal = True
    entry2.ordinal = 5
    entry2.iat_address = 0x1008

    mock_import = MagicMock()
    mock_import.name = "kernel32.dll"
    mock_import.entries = [entry1, entry2]

    mock_binary = MockPEBinary(
        optional_header=mock_opt_header,
        imports=[mock_import]
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_imports("dummy_path.dll")
    assert len(res) == 2
    assert res[0] == {
        "dll": "kernel32.dll",
        "name": "CreateFileW",
        "address": 0x401000,
        "ordinal": 0,
    }
    assert res[1] == {
        "dll": "kernel32.dll",
        "name": "ordinal_5",
        "address": 0x401008,
        "ordinal": 5,
    }


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_exports_pe(mock_parse, mock_is_file):
    mock_opt_header = MagicMock()
    mock_opt_header.imagebase = 0x140000000

    # Mock exported entry 1 (standard)
    entry1 = MagicMock()
    entry1.name = "fn1"
    entry1.is_forwarded = False
    entry1.address = 0x1000
    entry1.ordinal = 1

    # Mock exported entry 2 (forwarded)
    entry2 = MagicMock()
    entry2.name = "fn2"
    entry2.is_forwarded = True
    entry2.function_rva = 0x2000
    entry2.ordinal = 2

    mock_export = MagicMock()
    mock_export.entries = [entry1, entry2]

    mock_binary = MockPEBinary(
        optional_header=mock_opt_header,
        has_exports=True,
        export=mock_export
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_exports("dummy_path.exe")
    assert len(res) == 2
    assert res[0] == {
        "name": "fn1",
        "address": 0x140001000,
        "ordinal": 1,
    }
    assert res[1] == {
        "name": "fn2",
        "address": 0x140002000,
        "ordinal": 2,
    }


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_segments_pe(mock_parse, mock_is_file):
    mock_opt_header = MagicMock()
    mock_opt_header.imagebase = 0x400000

    # Section 1: Read + Exec (.text)
    s1 = MagicMock()
    s1.name = ".text"
    s1.virtual_address = 0x1000
    s1.virtual_size = 0x2000
    s1.sizeof_raw_data = 0x1800
    s1.characteristics = 0x60000000  # MEM_READ (0x40000000) | MEM_EXECUTE (0x20000000)

    # Section 2: Read + Write (.data)
    s2 = MagicMock()
    s2.name = ".data"
    s2.virtual_address = 0x3000
    s2.virtual_size = 0x1000
    s2.sizeof_raw_data = 0x200
    s2.characteristics = 0xC0000000  # MEM_READ (0x40000000) | MEM_WRITE (0x80000000)

    mock_binary = MockPEBinary(
        optional_header=mock_opt_header,
        sections=[s1, s2]
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_segments("dummy_path.exe")
    assert len(res) == 2
    assert res[0] == {
        "name": ".text",
        "virtual_address": 0x401000,
        "virtual_size": 0x2000,
        "raw_size": 0x1800,
        "permissions": 5,  # 4 (R) | 1 (X)
    }
    assert res[1] == {
        "name": ".data",
        "virtual_address": 0x403000,
        "virtual_size": 0x1000,
        "raw_size": 0x200,
        "permissions": 6,  # 4 (R) | 2 (W)
    }


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_mitigations_pe(mock_parse, mock_is_file):
    mock_opt_header = MagicMock()
    mock_opt_header.dll_characteristics = 0x4140  # CFG (0x4000) | NX (0x0100) | DYNAMIC_BASE (0x0040)

    mock_header = MagicMock()
    mock_header.machine = lief.PE.Header.MACHINE_TYPES.I386

    mock_config = MagicMock()
    mock_config.se_handler_count = 1

    mock_binary = MockPEBinary(
        optional_header=mock_opt_header,
        header=mock_header,
        has_configuration=True,
        load_configuration=mock_config,
        has_signatures=True
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_mitigations("dummy_path.exe")
    assert res == {
        "ASLR": True,
        "DEP/NX": True,
        "CFG": True,
        "SafeSEH": True,
        "Authenticode": True,
    }


# ---------------------------------------------------------------------------
# ELF Backend Tests
# ---------------------------------------------------------------------------

@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_imports_elf(mock_parse, mock_is_file):
    # Relocation referencing symbol
    r1 = MagicMock()
    r1.has_symbol = True
    r1.symbol.name = "puts"
    r1.address = 0x5000

    # Imported symbol with version information
    sym1 = MagicMock()
    sym1.name = "puts"
    sym1.has_version = True
    sym1.symbol_version.has_auxiliary_version = True
    sym1.symbol_version.symbol_version_auxiliary.name = "libc.so.6"

    mock_binary = MockELFBinary(
        relocations=[r1],
        imported_symbols=[sym1]
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_imports("dummy_path.elf")
    assert len(res) == 1
    assert res[0] == {
        "dll": "libc.so.6",
        "name": "puts",
        "address": 0x5000,
        "ordinal": 0,
    }


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_exports_elf(mock_parse, mock_is_file):
    sym = MagicMock()
    sym.name = "exported_fn"
    sym.value = 0x1000

    mock_binary = MockELFBinary(
        exported_symbols=[sym]
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_exports("dummy_path.elf")
    assert len(res) == 1
    assert res[0] == {
        "name": "exported_fn",
        "address": 0x1000,
        "ordinal": 0,
    }


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_segments_elf(mock_parse, mock_is_file):
    s1 = MagicMock()
    s1.name = ".text"
    s1.virtual_address = 0x1000
    s1.size = 0x500
    s1.flags = 6  # SHF_ALLOC (2) | SHF_EXECINSTR (4)
    s1.type = lief.ELF.Section.TYPE.PROGBITS

    s2 = MagicMock()
    s2.name = ".bss"
    s2.virtual_address = 0x2000
    s2.size = 0x100
    s2.flags = 3  # SHF_WRITE (1) | SHF_ALLOC (2)
    s2.type = lief.ELF.Section.TYPE.NOBITS

    mock_binary = MockELFBinary(
        sections=[s1, s2]
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_segments("dummy_path.elf")
    assert len(res) == 2
    assert res[0] == {
        "name": ".text",
        "virtual_address": 0x1000,
        "virtual_size": 0x500,
        "raw_size": 0x500,
        "permissions": 5,  # 4 (R) | 1 (X)
    }
    assert res[1] == {
        "name": ".bss",
        "virtual_address": 0x2000,
        "virtual_size": 0x100,
        "raw_size": 0,  # NOBITS section raw_size should be 0
        "permissions": 6,  # 4 (R) | 2 (W)
    }


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse")
def test_get_mitigations_elf(mock_parse, mock_is_file):
    mock_binary = MockELFBinary(
        is_pie=True,
        has_nx=True
    )
    mock_parse.return_value = mock_binary

    res = LiefBackend.get_mitigations("dummy_path.elf")
    assert res == {
        "ASLR": True,
        "DEP/NX": True,
        "CFG": False,
        "SafeSEH": False,
        "Authenticode": False,
    }


# ---------------------------------------------------------------------------
# General Error Handling Tests
# ---------------------------------------------------------------------------

def test_lief_backend_file_not_found():
    with pytest.raises(FileNotFoundError):
        LiefBackend.get_imports("non_existent_file")


@patch("pathlib.Path.is_file", return_value=True)
@patch("lief.parse", return_value=None)
def test_lief_backend_invalid_binary(mock_parse, mock_is_file):
    with pytest.raises(ValueError):
        LiefBackend.get_imports("invalid_file")
