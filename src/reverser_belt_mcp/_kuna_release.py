"""Pinned kuna decompiler release descriptor for one-shot install.

The MCP parses kuna's ``decompile-all --json`` / ``functions --json`` output, so
it is coupled to a specific kuna build. This module pins the exact version the
parser is tested against. Bumping kuna is a deliberate act: rebuild the release
assets (``.github/workflows/kuna-release.yml``), record the new archive hashes in
``SHA256`` here, and update ``KUNA_VERSION`` in the same commit.

Assets are per-platform archives published on the reverser-belt-mcp GitHub
releases. Each archive contains the ``kuna`` binary plus the SLEIGH ``specs/``
tree the in-process ``decompile-all`` path reads at runtime.
"""

from __future__ import annotations

import platform
from dataclasses import dataclass

__all__ = [
    "KUNA_VERSION",
    "RELEASE_REPO",
    "RELEASE_TAG",
    "SHA256",
    "KunaAsset",
    "UnsupportedPlatformError",
    "UnpinnedReleaseError",
    "current_target",
    "pinned_asset",
]

# The kuna build this MCP is tested against. Bump only alongside a rebuilt,
# re-hashed release (see module docstring).
KUNA_VERSION = "0.1.0"

# Where the per-platform archives live (GitHub owner/repo).
RELEASE_REPO = "project-lambda-zero/reverser-belt-mcp"
RELEASE_TAG = f"kuna-v{KUNA_VERSION}"

# (system, machine) lowercased -> rust target triple used in the archive name.
_TARGETS: dict[tuple[str, str], str] = {
    ("windows", "amd64"): "x86_64-pc-windows-msvc",
    ("windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("linux", "amd64"): "x86_64-unknown-linux-gnu",
    ("linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("linux", "arm64"): "aarch64-unknown-linux-gnu",
    ("darwin", "x86_64"): "x86_64-apple-darwin",
    ("darwin", "amd64"): "x86_64-apple-darwin",
    ("darwin", "arm64"): "aarch64-apple-darwin",
    ("darwin", "aarch64"): "aarch64-apple-darwin",
}

# target triple -> sha256 hex of ``kuna-<version>-<target>.tar.gz``.
#
# Empty until the matching archive is built and published for KUNA_VERSION. An
# absent entry makes ``pinned_asset`` fail closed rather than fetch an
# unverifiable file; the release workflow records the real hashes here.
SHA256: dict[str, str] = {}


class UnsupportedPlatformError(RuntimeError):
    """No pinned kuna target maps to the running platform."""


class UnpinnedReleaseError(RuntimeError):
    """The kuna archive for this platform/version has no recorded hash."""


@dataclass(frozen=True)
class KunaAsset:
    """A resolved, verifiable kuna release archive for one platform."""

    version: str
    target: str
    archive_name: str
    binary_name: str
    url: str
    sha256: str


def current_target() -> str:
    """Return the rust target triple for the running platform."""
    key = (platform.system().lower(), platform.machine().lower())
    target = _TARGETS.get(key)
    if target is None:
        raise UnsupportedPlatformError(
            f"no pinned kuna build for {platform.system()}/{platform.machine()}; "
            f"set KUNA_BIN to a local kuna build"
        )
    return target


def pinned_asset(target: str | None = None) -> KunaAsset:
    """Resolve the pinned, hash-verified archive for ``target`` (or this host).

    Raises ``UnpinnedReleaseError`` when no hash is recorded for the target, which is
    the state before the archive has been built and published for this version.
    """
    target = target or current_target()
    sha = SHA256.get(target, "")
    if not sha:
        raise UnpinnedReleaseError(
            f"kuna {KUNA_VERSION} has no published archive for {target}. "
            f"Build and publish it via .github/workflows/kuna-release.yml (release "
            f"tag {RELEASE_TAG}) and record its sha256 in "
            f"reverser_belt_mcp._kuna_release.SHA256, or set KUNA_BIN / "
            f"REVERSER_BELT_KUNA_URL to a local build."
        )
    archive_name = f"kuna-{KUNA_VERSION}-{target}.tar.gz"
    binary_name = "kuna.exe" if target.endswith("windows-msvc") else "kuna"
    url = f"https://github.com/{RELEASE_REPO}/releases/download/{RELEASE_TAG}/{archive_name}"
    return KunaAsset(
        version=KUNA_VERSION,
        target=target,
        archive_name=archive_name,
        binary_name=binary_name,
        url=url,
        sha256=sha,
    )
