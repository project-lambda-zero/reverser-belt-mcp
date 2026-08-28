"""Probe the kuna decompiler backend viability.

Diagnostic replacement for the retired IDA idalib probe. Resolves the kuna
executable the same way the server does (KUNA_BIN -> PATH -> local build),
checks it responds to `--version`, and optionally runs a smoke `functions`
inventory against a supplied binary.

Usage:
    python probe_kuna.py                       # resolve + version check only
    python probe_kuna.py --binary path/to.exe  # also run a functions smoke test
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def _print(msg: str) -> None:
    print(f"[probe] {msg}")


def _load_backend():
    src_dir = Path(__file__).resolve().parents[1] / "src"
    sys.path.insert(0, str(src_dir))
    import reverser_belt_mcp.kuna_backend as backend

    return backend


def probe_version(kuna_path: Path) -> bool:
    kuna_str = str(kuna_path)
    has_sep = "/" in kuna_str or "\\" in kuna_str
    if has_sep and not kuna_path.is_file():
        _print(f"FAIL: kuna binary not found at {kuna_path}")
        return False

    try:
        result = subprocess.run(
            [kuna_str, "--version"],
            text=True,
            capture_output=True,
            timeout=30,
        )
    except FileNotFoundError:
        _print(f"FAIL: kuna executable not found: {kuna_path}")
        return False
    except subprocess.TimeoutExpired:
        _print("FAIL: kuna --version timed out after 30s")
        return False

    if result.returncode != 0:
        _print(f"FAIL: kuna --version exited {result.returncode}")
        if result.stderr.strip():
            _print(result.stderr.strip())
        return False

    version = (result.stdout or result.stderr).strip()
    _print(f"OK: kuna reachable -- {version}")
    return True


def probe_functions(kuna_cli, binary: Path) -> bool:
    if not binary.is_file():
        _print(f"FAIL: target binary not found: {binary}")
        return False

    try:
        data = kuna_cli.functions(binary)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        _print(f"FAIL: functions smoke test errored: {exc}")
        return False

    count = data.get("count", len(data.get("functions", [])))
    _print(f"OK: functions inventory returned {count} function(s)")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe kuna decompiler viability")
    parser.add_argument(
        "--binary",
        type=Path,
        default=None,
        help="Optional target binary for a functions smoke test.",
    )
    args = parser.parse_args()

    backend = _load_backend()

    kuna_path = backend.find_kuna_binary()
    _print(f"Resolved kuna binary: {kuna_path}")

    if not probe_version(kuna_path):
        return 1

    if args.binary is not None:
        cli = backend.KunaCLI(kuna_path)
        if not probe_functions(cli, args.binary):
            return 1

    _print("PASS: kuna backend viable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
