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
        repo_root.parent / "kuna" / "decompiler" / "target" / "release" / "kuna.exe",
        repo_root.parent / "kuna" / "decompiler" / "target" / "release" / "kuna",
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

    def decompile_all(
        self,
        binary_path: str | Path,
        *,
        max_fn_seconds: int = 30,
        timeout: int | None = None,
        functions: list[str] | str | None = None,
        addresses: list[str | int] | str | int | None = None,
    ) -> dict[str, Any]:
        """Decompile functions in a binary in batch using Kuna.

        Runs `kuna decompile-all <binary_path> --json --max-fn-seconds <max_fn_seconds>`
        with optional function and address filters.

        Args:
            binary_path: Path to the target binary.
            max_fn_seconds: Watchdog timeout limit in seconds per function.
            timeout: Total subprocess execution timeout in seconds. If None,
                defaults to a calculated watchdog buffer.
            functions: Optional function name or list of function names to filter.
            addresses: Optional address (hex/int) or list of addresses to filter.

        Returns:
            dict: The parsed JSON dictionary containing decompilation output,
                including per-function code and error entries.

        Raises:
            FileNotFoundError: If the target binary or the kuna binary cannot be found.
            subprocess.TimeoutExpired: If the total command execution exceeds timeout.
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

        cmd = [
            str(self.kuna_path),
            "decompile-all",
            str(target_path),
            "--json",
            "--max-fn-seconds",
            str(max_fn_seconds),
        ]

        if functions is not None:
            if isinstance(functions, str):
                fn_arg = functions
            else:
                fn_arg = ",".join(functions)
            if fn_arg:
                cmd.extend(["--functions", fn_arg])

        if addresses is not None:
            if isinstance(addresses, (str, int)):
                addrs = [addresses]
            else:
                addrs = list(addresses)
            for addr in addrs:
                if isinstance(addr, int):
                    cmd.extend(["--addr", f"0x{addr:x}"])
                else:
                    addr_str = str(addr).strip()
                    if addr_str.startswith(("0x", "0X")):
                        cmd.extend(["--addr", addr_str])
                    else:
                        try:
                            val = int(addr_str, 16)
                            cmd.extend(["--addr", f"0x{val:x}"])
                        except ValueError:
                            cmd.extend(["--addr", addr_str])

        effective_timeout = timeout if timeout is not None else 300

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=effective_timeout,
            check=True,
        )

        return json.loads(result.stdout)

    def decompile_function(
        self,
        binary_path: str | Path,
        function_name_or_addr: str | int,
        *,
        max_fn_seconds: int = 30,
        timeout: int = 60,
    ) -> str:
        """Decompile a single function by address or name and return its pseudocode.

        Args:
            binary_path: Path to the target binary.
            function_name_or_addr: Function address (e.g. 0x140001064) or name.
            max_fn_seconds: Watchdog timeout limit in seconds for the function.
            timeout: Subprocess execution timeout in seconds.

        Returns:
            str: The decompiled C pseudocode for the function.

        Raises:
            FileNotFoundError: If the target binary or the kuna binary cannot be found.
            ValueError: If the function was not found in the binary.
            RuntimeError: If decompilation encountered an engine error.
            subprocess.TimeoutExpired: If the command execution exceeds timeout.
            subprocess.CalledProcessError: If the kuna process returns a non-zero exit code.
            json.JSONDecodeError: If the command output is not valid JSON.
        """
        target_str = str(function_name_or_addr).strip()

        if isinstance(function_name_or_addr, int):
            addresses: list[str | int] | None = [function_name_or_addr]
            functions: list[str] | None = None
        elif target_str.startswith(("0x", "0X")):
            addresses = [target_str]
            functions = None
        elif target_str.isdigit():
            addresses = [f"0x{int(target_str):x}"]
            functions = None
        else:
            functions = [target_str]
            addresses = None

        result_dict = self.decompile_all(
            binary_path,
            max_fn_seconds=max_fn_seconds,
            timeout=timeout,
            functions=functions,
            addresses=addresses,
        )

        funcs = result_dict.get("functions", [])
        if not funcs:
            raise ValueError(f"Function not found: {function_name_or_addr}")

        fn_entry = funcs[0]
        err = fn_entry.get("error")
        code = fn_entry.get("code")

        if err and not code:
            raise RuntimeError(f"Decompilation failed for {function_name_or_addr}: {err}")

        return code or ""
