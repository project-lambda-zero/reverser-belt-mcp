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
