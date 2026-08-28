# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
"""End-to-end flow test for the kuna backend (PRD A-1).

Exercises the full request path a consumer walks against a single binary:
``open_binary`` (upload) -> indexing -> ``list_functions`` -> ``decompile``
-> ``imports`` -> ``exports`` -> ``checksec``.

The test is hermetic and deterministic:

* A real fixture PE (``test_binaries/test_crypto.exe``) drives the LIEF paths
  (imports, exports, segments, mitigations) so those results are genuine.
* The kuna CLI is mocked at the ``KunaCLI`` boundary, so the function
  inventory and pseudocode are fixed and no ``kuna`` executable is required.
* The subprocess-spawning arbiter is neutralized. Indexing is performed by
  calling the real ``cache_generator.generate_cache`` (the exact routine the
  worker runs), and the ``imports``/``exports`` result caches are produced by
  the real ``binary_worker._handle_tool`` dispatch (LIEF-backed, no decompiler).

Every server-side read path (``open_binary``, ``list_functions``,
``decompile``, ``imports``, ``exports``, ``checksec``) is the production code.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp import binary_worker, server
from reverser_belt_mcp.cache_generator import generate_cache
from reverser_belt_mcp.kuna_backend import KunaCLI
from reverser_belt_mcp.lifecycle import LifecycleManager

FIXTURE = Path(__file__).resolve().parents[1] / "test_binaries" / "test_crypto.exe"

# PE image base for the fixture; function VMAs mirror kuna's absolute-address
# output style so the cache file names match what the server reads.
_IMAGE_BASE = 0x140000000
_F1 = _IMAGE_BASE + 0x1000  # 0x140001000
_F2 = _IMAGE_BASE + 0x2000  # 0x140002000
_F1_HEX = hex(_F1)
_F2_HEX = hex(_F2)


def _mock_kuna() -> MagicMock:
    """A KunaCLI whose function inventory and pseudocode are fixed."""
    k = MagicMock(spec=KunaCLI)
    k.functions.return_value = {
        "binary": str(FIXTURE),
        "count": 2,
        "functions": [
            {"name": "sub_140001000", "address": _F1},
            {"name": "sub_140002000", "address": _F2},
        ],
    }
    k.decompile_all.return_value = {
        "binary": str(FIXTURE),
        "count": 2,
        "functions": [
            {
                "name": "sub_140001000",
                "address": _F1,
                "address_hex": _F1_HEX,
                "code": "void sub_140001000(void)\n{\n  return;\n}",
            },
            {
                "name": "sub_140002000",
                "address": _F2,
                "address_hex": _F2_HEX,
                "code": "int sub_140002000(int a1)\n{\n  return a1 + 1;\n}",
            },
        ],
    }
    return k


@pytest.fixture
def e2e_env(monkeypatch):
    """Point the server at a temp cache and keep it fully in-process."""
    if not FIXTURE.is_file():
        pytest.skip(f"fixture PE missing: {FIXTURE}")

    tmp = Path(tempfile.mkdtemp(prefix="kuna_e2e_"))
    cache_dir = tmp / "cache"
    monkeypatch.setenv("REVERSER_BELT_MCP_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("REVERSER_BELT_MCP_PROJECT_DIR", str(tmp / "projects"))
    monkeypatch.setenv("REVERSER_BELT_MCP_IDA_DIR", str(tmp / "ida"))

    # Never spawn a real worker subprocess during the test.
    monkeypatch.setattr(LifecycleManager, "_start_arbiter", lambda self: None)
    # Force ``_fe()`` to rebuild its singleton against the temp cache dir.
    # monkeypatch restores the prior instance on teardown, so later tests are
    # unaffected.
    monkeypatch.setattr(server, "_frontend_instance", None)

    try:
        yield cache_dir
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_worker_tool(cache_dir: Path, sha: str, binary_id: str, tool: str) -> None:
    """Produce a tool result cache exactly as the background worker would.

    Drives the real ``binary_worker._handle_tool`` dispatch, which builds a
    LIEF-backed session stub and writes ``results/<tool>.json``.
    """
    sha_dir = cache_dir / sha
    results_dir = sha_dir / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    binary_worker._handle_tool(
        {"type": tool, "binary_id": binary_id}, sha_dir, results_dir, 0
    )


def test_kuna_e2e_full_flow(e2e_env):
    cache_dir = e2e_env

    # 1. Upload: register the binary through the real tool.
    rec = server.open_binary(str(FIXTURE))
    assert rec.get("status") != "error", rec
    binary_id = rec["binary_id"]
    sha = rec["sha256"]
    assert binary_id == f"b_{sha[:12]}"
    # A fresh binary is READY (workspace copy exists) but not yet INDEXED.
    assert rec["state"] in {"REGISTERED", "READY"}

    # Before indexing, the function list is not available yet.
    pending = server.list_functions(binary_id)
    assert pending["status"] == "pending"

    # 2. Indexing: run the exact routine the worker runs, with mocked kuna
    #    output and real LIEF metadata on the real PE.
    generate_cache(FIXTURE, cache_dir, sha, kuna_cli=_mock_kuna())
    assert (cache_dir / sha / "index.json").is_file()

    # Re-open reconciles persisted state against the new index.json on disk.
    reopened = server.open_binary(str(FIXTURE))
    assert reopened["state"] == "INDEXED"
    assert reopened["function_count"] == 2

    # 3. list_functions now reads the built index.
    listed = server.list_functions(binary_id)
    assert listed.get("status") != "pending"
    assert listed["total"] == 2
    names = {f["name"] for f in listed["functions"]}
    assert names == {"sub_140001000", "sub_140002000"}
    assert all(f["address"].startswith("0x") for f in listed["functions"])

    # 4. decompile returns the cached pseudocode for a known function.
    dec = server.decompile(binary_id, _F1_HEX)
    assert dec["status"] == "ready"
    assert dec["name"] == "sub_140001000"
    assert "sub_140001000" in dec["pseudocode"]

    # 5. imports: pending until the worker produces the result cache, then ready.
    imp_pending = server.imports(binary_id)
    assert imp_pending["status"] == "pending"
    _run_worker_tool(cache_dir, sha, binary_id, "imports")
    imp = server.imports(binary_id)
    assert imp["status"] == "ready"
    assert imp["total"] >= 1
    first = imp["imports"][0]
    assert set(first) >= {"address", "name", "ordinal", "library"}
    assert first["address"].startswith("0x")

    # 6. exports: same path. The fixture is an EXE with no exports, so the
    #    table is valid and empty; the shape and count must still agree.
    _run_worker_tool(cache_dir, sha, binary_id, "exports")
    exp = server.exports(binary_id)
    assert exp["status"] == "ready"
    assert isinstance(exp["exports"], list)
    assert exp["total"] == len(exp["exports"])

    # 7. checksec returns the PE mitigation summary computed at open time.
    cs = server.checksec(binary_id)
    assert cs["status"] == "ready"
    assert cs["type"] == "pe"
    for flag in ("aslr_pie", "nx", "cfg"):
        assert flag in cs
