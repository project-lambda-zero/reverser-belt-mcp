"""Cache generator module.

Batch generates decompile and index caches for a binary using LIEF and Kuna.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .function_index import build_function_index_from_kuna
from .kuna_backend import KunaCLI
from .lief_backend import LiefBackend
from .mutations import Generation

__all__ = ["generate_cache"]


def _atomic_write(path: Path, content: str) -> None:
    """Write content to a file atomically by using a temporary file."""
    temp = path.with_suffix(".tmp")
    try:
        temp.write_text(content, encoding="utf-8")
        temp.replace(path)
    except Exception as exc:
        print(f"[cache_generator] atomic write failed to {path}: {exc}", file=sys.stderr, flush=True)
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def generate_cache(
    binary_path: str | Path,
    cache_dir: str | Path,
    sha256: str,
    kuna_cli: KunaCLI | None = None,
    lief_backend: LiefBackend | None = None,
) -> None:
    """Batch generates decompile and index caches for a binary.

    Runs `kuna decompile-all --json`, writes `cache/<sha256>/index.json`,
    and writes per-function files `cache/<sha256>/decompile/0x<ea>.json`
    and `cache/<sha256>/decompile/<name>.json`.

    Args:
        binary_path: Path to the target binary file.
        cache_dir: Root cache directory.
        sha256: SHA-256 hash identifying the binary.
        kuna_cli: Optional pre-configured KunaCLI instance.
        lief_backend: Optional pre-configured LiefBackend instance.
    """
    binary_path = Path(binary_path)
    if not binary_path.is_file():
        raise FileNotFoundError(f"Binary not found: {binary_path}")

    if kuna_cli is None:
        kuna_cli = KunaCLI()
    if lief_backend is None:
        lief_backend = LiefBackend()

    sha_dir = Path(cache_dir) / sha256
    decompile_dir = sha_dir / "decompile"
    decompile_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build and save the function index
    index = build_function_index_from_kuna(binary_path, kuna_cli, lief_backend)
    index_path = sha_dir / "index.json"
    index.save(index_path)

    # 2. Decompile all functions to populate decompile cache files
    try:
        decompile_res = kuna_cli.decompile_all(binary_path)
        kuna_funcs = decompile_res.get("functions", [])
    except Exception as exc:
        raise RuntimeError(f"Kuna decompile-all failed: {exc}") from exc

    # Map address to entry for size and name info
    addr_to_entry = {entry.address: entry for entry in index.entries}
    current_gen = Generation(sha_dir).read()

    for f_dict in kuna_funcs:
        addr = f_dict.get("address", 0)
        addr_hex = f_dict.get("address_hex", f"0x{addr:x}").lower()
        name = f_dict.get("name", f"sub_{addr:x}")
        code = f_dict.get("code", "")
        error = f_dict.get("error")

        # Get size from index entry if available
        entry = addr_to_entry.get(addr)
        size_bytes = entry.size_bytes if entry else f_dict.get("size", 0)
        if entry:
            name = entry.name

        if error:
            result = {
                "address": addr_hex,
                "pseudocode": None,
                "error": str(error),
                "status": "ready",
                "generation": current_gen,
            }
        else:
            lines = code.splitlines()
            result = {
                "address": addr_hex,
                "name": name,
                "size_bytes": size_bytes,
                "pseudocode": "\n".join(lines),
                "line_count": len(lines),
                "truncated": False,
                "status": "ready",
                "generation": current_gen,
            }

        # Write by address
        safe_addr = addr_hex.replace("/", "_").replace("\\", "_").replace(":", "_")
        cache_file = decompile_dir / f"{safe_addr}.json"
        _atomic_write(cache_file, json.dumps(result, indent=2))

        # Write by name if name exists
        if name:
            safe_name = name.replace("/", "_").replace("\\", "_").replace(":", "_")
            name_file = decompile_dir / f"{safe_name}.json"
            _atomic_write(name_file, json.dumps(result, indent=2))
