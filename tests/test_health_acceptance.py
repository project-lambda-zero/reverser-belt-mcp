# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
"""Live-startup acceptance for the tool-surface HTTP contract (PRD A-3 / A-7 / A-8).

``test_tool_surface.py`` checks ``/health`` and ``/tools`` through a
``TestClient`` that never enters the app lifespan, so the ``_Frontend``
singleton stays cold and the checks amount to bare route enumeration.

This module drives the same two endpoints through real application startup:
entering the lifespan warms ``_fe()`` (settings load, cache recovery, thread
pool) exactly as the deployed uvicorn process does. That proves the server
still serves the frozen 84-tool contract after warm-up, which is what PRD A-3
requires of the running server, not merely at registration time.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp import server
from reverser_belt_mcp.http_api import create_app
from reverser_belt_mcp.lifecycle import LifecycleManager

# Reuse the single source of truth for the tool contract instead of re-listing
# 84 names here. pytest's prepend import mode puts this ``tests`` dir on
# ``sys.path``, so the sibling module imports cleanly.
from test_tool_surface import EXPECTED_TOOLS, TOOL_COUNT  # type: ignore[import-not-found]


@pytest.fixture
def warm_app(monkeypatch):
    """A ``TestClient`` bound to a lifespan-warmed app over a temp cache.

    Mirrors the hermetic setup in ``test_kuna_e2e``: temp cache/project/ida
    dirs, no real arbiter subprocess, and a reset frontend singleton
    (``monkeypatch`` restores the prior instance on teardown so later tests are
    unaffected). The ``with`` context enters ``_lifespan``, which warms
    ``_fe()``.
    """
    tmp = Path(tempfile.mkdtemp(prefix="kuna_health_"))
    monkeypatch.setenv("REVERSER_BELT_MCP_CACHE_DIR", str(tmp / "cache"))
    monkeypatch.setenv("REVERSER_BELT_MCP_PROJECT_DIR", str(tmp / "projects"))
    monkeypatch.setenv("REVERSER_BELT_MCP_IDA_DIR", str(tmp / "ida"))
    # Never spawn a real worker subprocess while the lifespan warms _fe().
    monkeypatch.setattr(LifecycleManager, "_start_arbiter", lambda self: None)
    # Force _fe() to rebuild its singleton against the temp cache dir.
    monkeypatch.setattr(server, "_frontend_instance", None)
    try:
        with TestClient(create_app()) as client:
            yield client
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_health_ok_with_full_tool_count_after_startup(warm_app) -> None:
    """PRD A-7: a warmed server reports ok with all 84 tools."""
    resp = warm_app.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "tools": TOOL_COUNT}


def test_tools_lists_full_surface_after_startup(warm_app) -> None:
    """PRD A-8: a warmed server enumerates all 84 tools with schema fields."""
    resp = warm_app.get("/tools")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == TOOL_COUNT
    names = {entry["name"] for entry in body}
    assert names == EXPECTED_TOOLS
    for entry in body:
        assert set(entry) >= {"name", "description", "parameters"}
        assert entry["parameters"], f"{entry['name']} exposes no parameter schema"
