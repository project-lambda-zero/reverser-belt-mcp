"""LIEF-based binary analysis backend.

Provides functions to parse PE and ELF imports, exports, and headers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import lief

__all__ = ["LiefBackend"]


class LiefBackend:
    """Backend utilizing the LIEF library to extract structural metadata from binaries."""

    @staticmethod
    def get_imports(binary_path: str | Path) -> list[dict[str, Any]]:
        """Get the imported symbols of a binary, grouped by library.

        Args:
            binary_path: Path to the PE or ELF binary.

        Returns:
            A list of import dictionaries, each containing keys:
            "dll", "name", "address", "ordinal".
        """
        path = Path(binary_path)
        if not path.is_file():
            raise FileNotFoundError(f"Binary not found: {path}")

        binary = lief.parse(str(path))
        if binary is None:
            raise ValueError(f"Invalid binary or unsupported format: {path}")

        results: list[dict[str, Any]] = []

        if isinstance(binary, lief.PE.Binary):
            imagebase = binary.optional_header.imagebase
            for imp in binary.imports:
                dll = imp.name
                for entry in imp.entries:
                    addr = imagebase + entry.iat_address if hasattr(entry, "iat_address") else 0
                    results.append({
                        "dll": dll,
                        "name": entry.name if not entry.is_ordinal else f"ordinal_{entry.ordinal}",
                        "address": addr,
                        "ordinal": entry.ordinal,
                    })

        elif isinstance(binary, lief.ELF.Binary):
            reloc_map = {}
            for r in binary.relocations:
                if r.has_symbol and r.symbol:
                    reloc_map[r.symbol.name] = r.address

            for sym in binary.imported_symbols:
                lib = "dynamic"
                if sym.has_version and sym.symbol_version:
                    if sym.symbol_version.has_auxiliary_version:
                        aux = sym.symbol_version.symbol_version_auxiliary
                        if aux and aux.name:
                            lib = aux.name

                addr = reloc_map.get(sym.name, 0)
                results.append({
                    "dll": lib,
                    "name": sym.name,
                    "address": addr,
                    "ordinal": 0,
                })

        return results

    @staticmethod
    def get_exports(binary_path: str | Path) -> list[dict[str, Any]]:
        """Get the exported symbols of a PE or ELF binary.

        Args:
            binary_path: Path to the PE or ELF binary.

        Returns:
            A list of export dictionaries, each containing keys:
            "name", "address", "ordinal".
        """
        path = Path(binary_path)
        if not path.is_file():
            raise FileNotFoundError(f"Binary not found: {path}")

        binary = lief.parse(str(path))
        if binary is None:
            raise ValueError(f"Invalid binary or unsupported format: {path}")

        results: list[dict[str, Any]] = []

        if isinstance(binary, lief.PE.Binary):
            if binary.has_exports:
                imagebase = binary.optional_header.imagebase
                exp = binary.get_export()
                if exp:
                    for entry in exp.entries:
                        # For forwarded exports, use entry.function_rva (string VA)
                        rva = entry.function_rva if entry.is_forwarded else entry.address
                        results.append({
                            "name": entry.name,
                            "address": imagebase + rva,
                            "ordinal": entry.ordinal,
                        })

        elif isinstance(binary, lief.ELF.Binary):
            for sym in binary.exported_symbols:
                results.append({
                    "name": sym.name,
                    "address": sym.value,
                    "ordinal": 0,
                })

        return results

    @staticmethod
    def get_segments(binary_path: str | Path) -> list[dict[str, Any]]:
        """Get segments/sections of a PE or ELF binary.

        Args:
            binary_path: Path to the PE or ELF binary.

        Returns:
            A list of segment dictionaries, each containing keys:
            "name", "virtual_address", "virtual_size", "raw_size", "permissions".
        """
        path = Path(binary_path)
        if not path.is_file():
            raise FileNotFoundError(f"Binary not found: {path}")

        binary = lief.parse(str(path))
        if binary is None:
            raise ValueError(f"Invalid binary or unsupported format: {path}")

        results: list[dict[str, Any]] = []

        if isinstance(binary, lief.PE.Binary):
            imagebase = binary.optional_header.imagebase
            for section in binary.sections:
                chars = section.characteristics
                perm = 0
                if chars & 0x40000000:
                    perm |= 4  # Read
                if chars & 0x80000000:
                    perm |= 2  # Write
                if chars & 0x20000000:
                    perm |= 1  # Execute

                results.append({
                    "name": section.name,
                    "virtual_address": imagebase + section.virtual_address,
                    "virtual_size": section.virtual_size,
                    "raw_size": section.sizeof_raw_data,
                    "permissions": perm,
                })

        elif isinstance(binary, lief.ELF.Binary):
            for section in binary.sections:
                flags = int(section.flags)
                perm = 4  # Default to read-only for mapped sections
                if flags & 1:  # SHF_WRITE
                    perm |= 2
                if flags & 4:  # SHF_EXECINSTR
                    perm |= 1

                is_nobits = section.type == lief.ELF.Section.TYPE.NOBITS
                raw_size = 0 if is_nobits else section.size

                results.append({
                    "name": section.name,
                    "virtual_address": section.virtual_address,
                    "virtual_size": section.size,
                    "raw_size": raw_size,
                    "permissions": perm,
                })

        return results

    @staticmethod
    def get_mitigations(binary_path: str | Path) -> dict[str, bool]:
        """Get security mitigations for a PE or ELF binary.

        Args:
            binary_path: Path to the PE or ELF binary.

        Returns:
            A dictionary with keys:
            "ASLR", "DEP/NX", "CFG", "SafeSEH", "Authenticode".
        """
        path = Path(binary_path)
        if not path.is_file():
            raise FileNotFoundError(f"Binary not found: {path}")

        binary = lief.parse(str(path))
        if binary is None:
            raise ValueError(f"Invalid binary or unsupported format: {path}")

        mitigations = {
            "ASLR": False,
            "DEP/NX": False,
            "CFG": False,
            "SafeSEH": False,
            "Authenticode": False,
        }

        if isinstance(binary, lief.PE.Binary):
            opt = binary.optional_header
            dll_chars = opt.dll_characteristics

            # ASLR / Dynamic Base
            mitigations["ASLR"] = bool(dll_chars & 0x0040)

            # DEP/NX / NX Compat
            mitigations["DEP/NX"] = bool(dll_chars & 0x0100)

            # CFG / Control Flow Guard
            mitigations["CFG"] = bool(dll_chars & 0x4000)

            # SafeSEH (only 32-bit PE uses SafeSEH)
            if binary.header.machine != lief.PE.Header.MACHINE_TYPES.AMD64:
                if binary.has_configuration:
                    config = binary.load_configuration
                    se_handler_count = getattr(config, "se_handler_count", 0)
                    seh_functions = getattr(config, "seh_functions", [])
                    mitigations["SafeSEH"] = se_handler_count > 0 or len(seh_functions) > 0

            # Authenticode
            mitigations["Authenticode"] = binary.has_signatures

        elif isinstance(binary, lief.ELF.Binary):
            mitigations["ASLR"] = getattr(binary, "is_pie", False)
            mitigations["DEP/NX"] = getattr(binary, "has_nx", False)

        return mitigations

