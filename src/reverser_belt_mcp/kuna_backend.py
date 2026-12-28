"""Wrapper module for the Kuna decompiler CLI backend.

Provides the interface to invoke the rust decompiler and parse its output, plus
one-shot provisioning of a pinned kuna build (``ensure_kuna`` / ``install_kuna``)
so a fresh install works without a manual Rust toolchain build.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from ._kuna_release import KUNA_VERSION, pinned_asset

__all__ = [
    "KunaCLI",
    "find_kuna_binary",
    "ensure_kuna",
    "install_kuna",
    "main_install_kuna",
]

_BINARY_NAMES = ("kuna.exe", "kuna")


def _os_cache_root() -> Path:
    """Per-user cache root, resolved with the stdlib (no platformdirs dep)."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
        return root / "reverser-belt-mcp" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "reverser-belt-mcp"
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base) if base else Path.home() / ".cache"
    return root / "reverser-belt-mcp"


def _install_root() -> Path:
    override = os.environ.get("REVERSER_BELT_KUNA_DIR")
    if override:
        return Path(override)
    return _os_cache_root() / "kuna"


def _install_dir(version: str = KUNA_VERSION) -> Path:
    """Versioned install directory so a pin bump never reuses an old binary."""
    return _install_root() / f"kuna-{version}"


def find_kuna_binary() -> Path:
    """Locate the kuna decompiler binary.

    Resolution order: the ``KUNA_BIN`` environment variable (file or a directory
    containing the binary), ``PATH``, a sibling ``kuna`` checkout, the vendored
    build under ``vendor/kuna``, the managed install cache, then a bare ``kuna``
    name. Pure lookup -- it never downloads; call ``ensure_kuna`` for that.
    """
    kuna_bin = os.environ.get("KUNA_BIN")
    if kuna_bin:
        path = Path(kuna_bin)
        if path.is_file():
            return path
        if path.is_dir():
            for name in _BINARY_NAMES:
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
        repo_root / "vendor" / "kuna" / "decompiler" / "target" / "release" / "kuna.exe",
        repo_root / "vendor" / "kuna" / "decompiler" / "target" / "release" / "kuna",
    ]
    try:
        install_dir: Path | None = _install_dir()
    except (OSError, RuntimeError):
        # No resolvable home/cache dir (e.g. a stripped environment): the
        # managed-cache candidate is simply unavailable, not a hard error.
        install_dir = None
    if install_dir is not None:
        candidates.extend(install_dir / name for name in _BINARY_NAMES)
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    return Path("kuna")


def _specs_dir_for(binary: Path) -> Path | None:
    """SLEIGH ``specs/`` colocated with a managed kuna install, if present.

    Downloaded archives place ``specs/`` next to the binary; the in-process
    ``decompile-all`` path reads them via ``KUNA_SPECS``. A sibling-checkout or
    vendored build resolves its own specs through kuna's repo-root logic, so
    this returns ``None`` for those layouts.
    """
    specs = binary.parent / "specs"
    if specs.is_dir():
        return specs
    return None


def _download(url: str, dest: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "reverser-belt-mcp"})
    with urllib.request.urlopen(request) as response, dest.open("wb") as handle:
        shutil.copyfileobj(response, handle)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_extract(archive: tarfile.TarFile, dest: Path) -> None:
    """Extract ``archive`` into ``dest``, rejecting members that escape it."""
    dest = dest.resolve()
    dest_prefix = str(dest) + os.sep
    for member in archive.getmembers():
        target = (dest / member.name).resolve()
        if str(target) != str(dest) and not str(target).startswith(dest_prefix):
            raise RuntimeError(f"unsafe path in kuna archive: {member.name}")
    archive.extractall(dest)


def _archive_root(staging: Path, binary_name: str) -> Path:
    """Return the extracted directory that holds the kuna binary."""
    if (staging / binary_name).is_file():
        return staging
    for child in staging.iterdir():
        if child.is_dir() and (child / binary_name).is_file():
            return child
    raise RuntimeError(f"kuna archive did not contain {binary_name}")


def install_kuna(*, force: bool = False) -> Path:
    """Download, verify, and unpack the pinned kuna archive into the cache.

    Returns the path to the installed binary. Idempotent unless ``force``.

    Source resolution:
      * ``REVERSER_BELT_KUNA_ARCHIVE`` -- install from a local ``.tar.gz`` (for
        air-gapped hosts or a locally built archive); verified if
        ``REVERSER_BELT_KUNA_SHA256`` is set.
      * ``REVERSER_BELT_KUNA_URL`` + ``REVERSER_BELT_KUNA_SHA256`` -- install
        from a self-hosted mirror (hash required).
      * otherwise the pinned GitHub release archive (hash required; fails closed
        via ``UnpinnedReleaseError`` until published for this version).
    """
    install_dir = _install_dir()
    binary_name = "kuna.exe" if os.name == "nt" else "kuna"
    installed = install_dir / binary_name
    if installed.is_file() and not force:
        return installed

    url = os.environ.get("REVERSER_BELT_KUNA_URL")
    sha = os.environ.get("REVERSER_BELT_KUNA_SHA256", "")
    local_archive = os.environ.get("REVERSER_BELT_KUNA_ARCHIVE")
    if not url and not local_archive:
        asset = pinned_asset()
        url = asset.url
        sha = asset.sha256

    with tempfile.TemporaryDirectory(prefix="kuna-install-") as tmp:
        tmpdir = Path(tmp)
        archive = tmpdir / "kuna.tar.gz"
        if local_archive:
            source = Path(local_archive)
            if not source.is_file():
                raise FileNotFoundError(f"REVERSER_BELT_KUNA_ARCHIVE not found: {source}")
            shutil.copyfile(source, archive)
        else:
            _download(url, archive)

        if sha:
            actual = _sha256_file(archive)
            if actual.lower() != sha.lower():
                raise RuntimeError(f"kuna archive sha256 mismatch: expected {sha}, got {actual}")
        elif not local_archive:
            raise RuntimeError("refusing to install an unverified remote kuna archive (no sha256)")

        staging = tmpdir / "unpack"
        staging.mkdir()
        with tarfile.open(archive, "r:gz") as handle:
            _safe_extract(handle, staging)

        root = _archive_root(staging, binary_name)
        install_dir.parent.mkdir(parents=True, exist_ok=True)
        if install_dir.exists():
            shutil.rmtree(install_dir)
        shutil.move(str(root), str(install_dir))

    if os.name != "nt":
        os.chmod(installed, 0o755)
    if not installed.is_file():
        raise RuntimeError(f"kuna install produced no binary at {installed}")
    return installed


def ensure_kuna() -> Path:
    """Return a usable kuna binary, installing the pinned release if absent."""
    path = find_kuna_binary()
    if path.is_file():
        return path
    return install_kuna()


def main_install_kuna(argv: list[str] | None = None) -> int:
    """Console entry point: ``reverser-belt-install-kuna``."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="reverser-belt-install-kuna",
        description="Download and install the pinned kuna decompiler backend.",
    )
    parser.add_argument("--force", action="store_true", help="reinstall even if already present")
    args = parser.parse_args(argv)
    try:
        path = install_kuna(force=args.force)
    except (OSError, RuntimeError) as exc:
        print(f"kuna install failed: {exc}", file=sys.stderr)
        return 1
    print(f"kuna installed: {path}")
    return 0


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
        self.specs_dir = _specs_dir_for(self.kuna_path)

    def _subprocess_env(self) -> dict[str, str] | None:
        """Environment for kuna subprocesses.

        Points a relocated (downloaded) kuna at its colocated SLEIGH specs via
        ``KUNA_SPECS``. Returns ``None`` (inherit the parent environment) when
        specs resolve on their own or the caller already set ``KUNA_SPECS``.
        """
        if self.specs_dir is None or "KUNA_SPECS" in os.environ:
            return None
        env = dict(os.environ)
        env["KUNA_SPECS"] = str(self.specs_dir)
        return env

    def functions(self, binary_path: str | Path, *, timeout: int = 30) -> dict[str, Any]:
        """Get the function inventory of a binary.

        Runs `kuna functions <binary_path> --json` and parses the output. This
        is the cheap discovery pass (address + name for every function); it
        returns in seconds even for multi-thousand-function images, unlike a
        whole-binary ``decompile-all``.

        Args:
            binary_path: Path to the target binary.
            timeout: Subprocess execution timeout in seconds.

        Returns:
            dict: The parsed JSON dictionary containing the function list.

        Raises:
            FileNotFoundError: If the target binary or the kuna binary cannot be found.
            subprocess.TimeoutExpired: If the command execution exceeds ``timeout`` seconds.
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
            timeout=timeout,
            check=True,
            stdin=subprocess.DEVNULL,
            env=self._subprocess_env(),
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
            stdin=subprocess.DEVNULL,
            env=self._subprocess_env(),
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
