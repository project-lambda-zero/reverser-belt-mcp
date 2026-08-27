"""Wrapper module for the Kuna decompiler CLI backend.

Provides the interface to invoke the rust decompiler and parse its output.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

__all__ = ["KunaCLI", "find_kuna_binary"]


def find_kuna_binary() -> Path:
    """Locate the kuna decompiler binary on the system.

    Checks the KUNA_BIN environment variable, PATH, and default build paths.
    """
    kuna_bin = os.environ.get("KUNA_BIN")
    if kuna_bin:
        path = Path(kuna_bin)
        if path.is_file():
            return path
        if path.is_dir():
            for name in ("kuna.exe", "kuna"):
                candidate = path / name
                if candidate.is_file():
                    return candidate
        return path

    which_kuna = shutil.which("kuna")
    if which_kuna:
        return Path(which_kuna)

    repo_root = Path(__file__).resolve().parent.parent.parent
    candidates = [
        repo_root.parent / "kuna" / "target" / "release" / "kuna.exe",
        repo_root.parent / "kuna" / "target" / "release" / "kuna",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    return Path("kuna")


class KunaCLI:
    """Python wrapper for interacting with the Kuna decompiler command-line interface."""

    def __init__(self, kuna_path: Path | str | None = None) -> None:
        """Initialize the Kuna CLI wrapper.

        Args:
            kuna_path: Explicit path to the kuna binary. If None, resolves automatically.
        """
        if kuna_path is None:
            self.kuna_path = find_kuna_binary()
        else:
            self.kuna_path = Path(kuna_path)

    def functions(self, binary_path: str | Path) -> dict[str, Any]:
        """Get the function inventory of a binary.

        Runs `kuna functions <binary_path> --json` and parses the output.

        Args:
            binary_path: Path to the target binary.

        Returns:
            dict: The parsed JSON dictionary containing the function list.

        Raises:
            FileNotFoundError: If the target binary or the kuna binary cannot be found.
            subprocess.TimeoutExpired: If the command execution exceeds 30 seconds.
            subprocess.CalledProcessError: If the kuna process returns a non-zero exit code.
            json.JSONDecodeError: If the command output is not valid JSON.
        """
        target_path = Path(binary_path)
        if not target_path.exists():
            raise FileNotFoundError(f"Target binary not found: {binary_path}")

        kuna_str = str(self.kuna_path)
        if os.path.sep in kuna_str or (os.path.altsep and os.path.altsep in kuna_str):
            if not self.kuna_path.is_file():
                raise FileNotFoundError(f"Kuna binary not found at specified path: {self.kuna_path}")

        cmd = [str(self.kuna_path), "functions", str(target_path), "--json"]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=True,
        )

        return json.loads(result.stdout)
