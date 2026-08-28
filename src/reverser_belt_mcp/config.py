"""Runtime configuration loaded from environment variables.

Resolves the project and cache directory paths plus a few tunables
from ``REVERSER_BELT_MCP_*`` environment variables, applying defaults
when they are unset.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

__all__ = ["Settings", "load_settings"]


@dataclass(frozen=True, slots=True)
class Settings:
    """Resolved runtime settings for the Reverser Belt MCP server.

    Attributes:
        project_dir: Directory used to store analysis projects.
        cache_dir: Directory used for the shared analysis cache.
        max_binary_size_mb: Upper bound on accepted binary size, in megabytes.
        idle_timeout_s: Seconds an idle binary stays loaded before being closed.
        max_concurrent_workers: Maximum number of concurrent worker processes.
    """
    project_dir: Path
    cache_dir: Path
    max_binary_size_mb: int = 200
    idle_timeout_s: int = 900
    max_concurrent_workers: int = 3  # worker count bound by disk I/O contention


def _env_path(name: str, default: Path) -> Path:
    """Read a path from an environment variable, falling back to ``default``.

    Args:
        name: Environment variable name.
        default: Path returned when the variable is unset or blank.

    Returns:
        The configured path, or ``default`` when no override is set.
    """
    raw = os.environ.get(name, "").strip()
    return Path(raw) if raw else default


def _env_int(name: str, default: int) -> int:
    """Read an integer from an environment variable, falling back to ``default``.

    Args:
        name: Environment variable name.
        default: Value returned when the variable is unset or blank.

    Returns:
        The parsed integer, or ``default`` when no override is set.

    Raises:
        ValueError: If the variable is set to a non-integer value.
    """
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


def load_settings() -> Settings:
    """Build a :class:`Settings` instance from environment variables.

    Resolves project and cache directories to absolute paths and creates
    them on disk if they do not already exist.

    Returns:
        A populated :class:`Settings` value with all directories materialised.
    """
    project_dir = _env_path("REVERSER_BELT_MCP_PROJECT_DIR", Path("projects"))
    cache_dir = _env_path("REVERSER_BELT_MCP_CACHE_DIR", Path("cache"))
    settings = Settings(
        project_dir=project_dir.resolve(),
        cache_dir=cache_dir.resolve(),
        max_binary_size_mb=_env_int("REVERSER_BELT_MCP_MAX_BINARY_SIZE_MB", 200),
        idle_timeout_s=_env_int("REVERSER_BELT_MCP_IDLE_TIMEOUT_S", 900),
        max_concurrent_workers=_env_int("REVERSER_BELT_MCP_MAX_CONCURRENT_WORKERS", 3),
    )
    settings.project_dir.mkdir(parents=True, exist_ok=True)
    settings.cache_dir.mkdir(parents=True, exist_ok=True)
    return settings
