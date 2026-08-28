# ruff: noqa: E402, I001
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp import server
from reverser_belt_mcp import kuna_backend
from reverser_belt_mcp.lifecycle import LifecycleManager, BinaryLifecycle, BinaryState


@pytest.fixture
def custom_tmp_dir():
    """Temp directory fixture avoiding Windows pytest temp permission issues."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


def _seed_binary(cache_dir: Path, sha: str, func_count: int) -> None:
    """Write a workspace binary and index.json so reconcile promotes to INDEXED."""
    bdir = cache_dir / sha
    (bdir / "workspace").mkdir(parents=True, exist_ok=True)
    (bdir / "workspace" / "sample.bin").write_bytes(b"MZ")
    (bdir / "index.json").write_text(
        json.dumps({"functions": {f"0x{i:x}": {} for i in range(func_count)}}),
        encoding="utf-8",
    )
    (bdir / "request_queue.jsonl").write_text("req1\nreq2\n", encoding="utf-8")
    (bdir / "write_queue.jsonl").write_text("wr1\n", encoding="utf-8")


def test_worker_status_reports_kuna_health_and_indexing(custom_tmp_dir, monkeypatch):
    cache_dir = custom_tmp_dir / "cache"
    cache_dir.mkdir()
    sha = "a" * 64
    _seed_binary(cache_dir, sha, func_count=3)

    lm = LifecycleManager(cache_dir=cache_dir, ida_dir=Path("mock_ida"), max_workers=1)
    # Persist state.json as stale READY; reconcile inside worker_status must
    # promote it to INDEXED because index.json exists on disk.
    lc = BinaryLifecycle(
        binary_id="b_" + sha[:12],
        sha256=sha,
        original_path="orig/sample.bin",
        root_filename="sample.bin",
        size_bytes=2,
        state=BinaryState.READY,
        function_count=0,
    )
    lm._save(lc)

    fe = types.SimpleNamespace(
        settings=types.SimpleNamespace(cache_dir=cache_dir),
        lifecycle=lm,
    )
    monkeypatch.setattr(server, "_frontend_instance", fe)

    # Healthy kuna backend: real dummy file + faked --version invocation.
    kbin = custom_tmp_dir / "kuna.exe"
    kbin.write_text("dummy")
    monkeypatch.setattr(kuna_backend, "find_kuna_binary", lambda: kbin)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="kuna 1.2.3\n", stderr=""),
    )

    out = server.worker_status()

    kb = out["kuna_backend"]
    assert kb["exists"] is True
    assert kb["status"] == "healthy"
    assert kb["version"] == "kuna 1.2.3"
    assert kb["error"] is None
    assert set(kb) >= {"binary_path", "exists", "status", "version", "error"}

    assert out["total"] == 1
    w = out["workers"][0]
    # Reconciled state, not the stale persisted READY.
    assert w["indexing_state"] == "INDEXED"
    assert w["indexing_progress"] == "completed"
    assert w["function_count"] == 3
    # Split queue accounting.
    assert w["request_queue_depth"] == 2
    assert w["write_queue_depth"] == 1
    assert w["queue_depth"] == 3
    assert out["total_queue_depth"] == 3


def test_worker_status_reports_missing_kuna_binary(custom_tmp_dir, monkeypatch):
    cache_dir = custom_tmp_dir / "cache"
    cache_dir.mkdir()

    lm = LifecycleManager(cache_dir=cache_dir, ida_dir=Path("mock_ida"), max_workers=1)
    fe = types.SimpleNamespace(
        settings=types.SimpleNamespace(cache_dir=cache_dir),
        lifecycle=lm,
    )
    monkeypatch.setattr(server, "_frontend_instance", fe)

    missing = custom_tmp_dir / "does_not_exist" / "kuna.exe"
    monkeypatch.setattr(kuna_backend, "find_kuna_binary", lambda: missing)

    out = server.worker_status()

    kb = out["kuna_backend"]
    assert kb["exists"] is False
    assert kb["status"] == "unhealthy"
    assert kb["version"] is None
    assert kb["error"] == "Binary not found on system paths or KUNA_BIN"
    assert out["workers"] == []
    assert out["total"] == 0
    assert out["total_queue_depth"] == 0
