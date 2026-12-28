"""Cache generator module.

Builds the function index for a binary using LIEF and Kuna. Per-function
decompile caches are filled lazily by the worker on demand, not here.
"""

from __future__ import annotations

from pathlib import Path

from .function_index import build_function_index_from_kuna
from .kuna_backend import KunaCLI
from .lief_backend import LiefBackend

__all__ = ["generate_cache"]


def generate_cache(
    binary_path: str | Path,
    cache_dir: str | Path,
    sha256: str,
    kuna_cli: KunaCLI | None = None,
    lief_backend: LiefBackend | None = None,
) -> None:
    """Build and persist the function index for a binary.

    Writes `cache/<sha256>/index.json` from the inventory-first builder.
    Per-function pseudocode files (`cache/<sha256>/decompile/*.json`) are not
    written here; the worker fills them lazily on the first decompile request
    for each function.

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

    # Build and save the function index. This is inventory-first and bounded
    # (see build_function_index_from_kuna): fast for any image, and it never
    # triggers an unbounded whole-binary decompile.
    #
    # Per-function decompile cache files are NOT pre-populated here. A prior
    # eager `decompile-all` over every function is what hung the worker on
    # large images. Decompilation is now lazy: session.decompile() queues a
    # single function on a cache miss and the worker fills it on demand.
    index = build_function_index_from_kuna(binary_path, kuna_cli, lief_backend)
    index_path = sha_dir / "index.json"
    index.save(index_path)
