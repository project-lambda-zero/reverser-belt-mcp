# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
"""VR-critical signal acceptance test (PRD A-2).

Drives the six signals the AILA vulnerability-research module depends on
(``imports``, ``exports``, ``checksec``, ``capa_scan``, ``classify_behavior``,
``binary_survey``) end to end against a real PE fixture through the real
server and worker dispatch, backed by the real kuna decompiler plus LIEF.

Unlike ``test_kuna_e2e`` (which mocks the kuna subprocess for a hermetic
happy-path flow), this test exercises the genuine analysis engines so the
``status: ready`` envelopes carry populated data: real import tables from
LIEF, real capability matches from the CAPA rule engine over kuna-derived
call graphs, and real ATT&CK behavior mapping.

The binary is indexed once for all six assertions to keep the run cost to a
single whole-binary decompile. The test skips cleanly when the kuna binary
is not resolvable on the host or the fixture PE is absent, mirroring the
environment gating in ``test_kuna_e2e``.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp import binary_worker, server
from reverser_belt_mcp.cache_generator import generate_cache
from reverser_belt_mcp.kuna_backend import KunaCLI, find_kuna_binary
from reverser_belt_mcp.lifecycle import LifecycleManager

FIXTURE = Path(__file__).resolve().parents[1] / "test_binaries" / "test_crypto.exe"


def _kuna_available() -> bool:
    """True when the kuna binary resolves to a real executable.

    ``find_kuna_binary`` never raises: it falls back to a bare ``Path("kuna")``
    when nothing is found, so a real-file check (or PATH resolution for the
    bare-name fallback) is required to gate the test correctly.
    """
    try:
        path = find_kuna_binary()
    except (FileNotFoundError, OSError, RuntimeError):
        return False
    if path.is_file():
        return True
    return shutil.which(str(path)) is not None


pytestmark = pytest.mark.skipif(
    not FIXTURE.is_file() or not _kuna_available(),
    reason="requires the test_crypto.exe fixture and a resolvable kuna binary",
)


@pytest.fixture
def indexed_binary(monkeypatch):
    """Register + index the fixture PE with the real kuna backend.

    Yields ``binary_id`` with the binary reconciled to INDEXED and the
    per-tool result caches produced exactly as the background worker
    produces them. Indexing runs a single whole-binary decompile.
    """
    tmp = Path(tempfile.mkdtemp(prefix="vr_signals_"))
    cache_dir = tmp / "cache"
    monkeypatch.setenv("REVERSER_BELT_MCP_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("REVERSER_BELT_MCP_PROJECT_DIR", str(tmp / "projects"))
    monkeypatch.setenv("REVERSER_BELT_MCP_IDA_DIR", str(tmp / "ida"))

    # Never spawn a real worker subprocess; drive the dispatch inline instead.
    monkeypatch.setattr(LifecycleManager, "_start_arbiter", lambda self: None)
    # Force ``_fe()`` to rebuild its singleton against the temp cache dir.
    monkeypatch.setattr(server, "_frontend_instance", None)

    try:
        rec = server.open_binary(str(FIXTURE))
        assert rec.get("status") != "error", rec
        binary_id = rec["binary_id"]
        sha = rec["sha256"]

        # Index with the real kuna decompiler + real LIEF metadata.
        generate_cache(FIXTURE, cache_dir, sha, kuna_cli=KunaCLI())
        assert (cache_dir / sha / "index.json").is_file()

        reopened = server.open_binary(str(FIXTURE))
        assert reopened["state"] == "INDEXED"
        assert reopened["function_count"] > 0

        # Produce the worker-backed result caches for the queue-driven tools.
        sha_dir = cache_dir / sha
        results_dir = sha_dir / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        for tool in ("imports", "exports", "capa_scan", "classify_behavior",
                     "binary_survey"):
            binary_worker._handle_tool(
                {"type": tool, "binary_id": binary_id}, sha_dir, results_dir, 0
            )

        yield binary_id
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_vr_critical_signals_ready_and_populated(indexed_binary):
    binary_id = indexed_binary

    # 1. imports: real LIEF import table, populated and internally consistent.
    imp = server.imports(binary_id)
    assert imp["status"] == "ready"
    assert imp["total"] >= 1
    assert imp["total"] == len(imp["imports"])
    first = imp["imports"][0]
    assert set(first) >= {"address", "name", "ordinal", "library"}
    assert first["address"].startswith("0x")
    assert first["name"]
    assert first["library"]

    # 2. exports: test_crypto.exe is an EXE with no exports; the envelope must
    #    still be a valid, internally consistent empty table.
    exp = server.exports(binary_id)
    assert exp["status"] == "ready"
    assert isinstance(exp["exports"], list)
    assert exp["total"] == len(exp["exports"])

    # 3. checksec: PE mitigation flags computed at open time.
    cs = server.checksec(binary_id)
    assert cs["status"] == "ready"
    assert cs["type"] == "pe"
    for flag in ("aslr_pie", "nx", "cfg"):
        assert flag in cs
        assert isinstance(cs[flag], bool)

    # 4. capa_scan: CAPA rule engine over the kuna-derived call graph produces
    #    at least one genuine capability match on the crypto fixture.
    capa = server.capa_scan(binary_id)
    assert capa["status"] == "ready"
    assert isinstance(capa["capabilities"], list)
    assert capa["matches"] >= 1
    assert capa["matches"] == len(capa["capabilities"])
    cap = capa["capabilities"][0]
    assert set(cap) >= {"rule", "namespace", "category", "functions", "context"}
    assert cap["rule"]
    assert isinstance(cap["functions"], list) and cap["functions"]

    # 5. classify_behavior: imported APIs mapped to ATT&CK-aligned categories.
    beh = server.classify_behavior(binary_id)
    assert beh["status"] == "ready"
    assert beh["categories_detected"] >= 1
    assert beh["total_apis_matched"] >= 1
    behaviors = beh["behaviors"]
    assert isinstance(behaviors, dict) and behaviors
    assert beh["categories_detected"] == len(behaviors)
    for names in behaviors.values():
        assert isinstance(names, list) and names
        assert all(isinstance(n, str) and n for n in names)

    # 6. binary_survey: one-call orientation with overview, attack surface, and
    #    complexity hotspots drawn from the cached index.
    survey = server.binary_survey(binary_id)
    assert survey["status"] == "ready"
    overview = survey["overview"]
    assert overview["total_functions"] >= 1
    assert overview["functions_user"] >= 1
    assert "mitigations" in overview
    assert set(survey["attack_surface"]) >= {
        "exported_functions", "imports_dangerous", "imports_network",
    }
    hotspots = survey["hotspots"]
    assert isinstance(hotspots, list) and hotspots
    top = hotspots[0]
    assert set(top) >= {"name", "address", "complexity"}
    assert top["address"].startswith("0x")
