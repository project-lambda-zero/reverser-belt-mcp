# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ida_headless_mcp.function_index import FunctionIndex, FunctionIndexEntry
from ida_headless_mcp.lifecycle import BinaryState
from ida_headless_mcp.session import BinaryRecord, IDABinarySessionManager


def test_capa_scan_success():
    """Verify that capa_scan correctly evaluates rules against user entries."""
    # 1. Stub the manager
    mgr = IDABinarySessionManager.__new__(IDABinarySessionManager)

    # 2. Populate records and indices
    binary_id = "b_test_binary"
    mgr._active_binary_id = binary_id
    mgr._require = lambda bid: mgr._records[bid]
    mgr._records = {
        binary_id: BinaryRecord(
            binary_id=binary_id,
            path=Path("dummy"),
            sha256="test_binary",
            size_bytes=1000,
            format="PE",
            arch="x86_64",
            bits=64,
            entry_points=[],
            function_count=2,
            segment_count=0,
            imports_count=0,
            exports_count=0,
            strings_count=0,
            mitigations={},
            sections=[],
            active=True,
            root_filename="dummy",
            analysis_ready=True,
        )
    }

    # 3. Create mock index entries
    # e1 is user function, e2 is library function
    e1 = FunctionIndexEntry(
        address=0x1000,
        name="sub_1000",
        size_bytes=100,
        cyclomatic_complexity=2,
        is_thunk=False,
        is_library=False,
        callers=(),
        callees=("VirtualAlloc", "GetProcAddress"),
        string_refs=("http://malicious-domain.com",),
    )
    e2 = FunctionIndexEntry(
        address=0x2000,
        name="VirtualAlloc",
        size_bytes=20,
        cyclomatic_complexity=1,
        is_thunk=True,
        is_library=True,
        callers=("sub_1000",),
        callees=(),
        string_refs=(),
    )
    mgr._indices = {
        binary_id: FunctionIndex(entries=[e1, e2])
    }

    # 4. Mock lifecycle and ensure_indexed to satisfy @requires(BinaryState.INDEXED)
    class StubLC:
        def __init__(self):
            self.state = BinaryState.INDEXED

    class StubLifecycle:
        def get(self, bid):
            return StubLC()
        def _reconcile(self, lc):
            pass

    mgr._lifecycle = StubLifecycle()
    mgr._ensure_indexed = lambda bid: None

    # 5. Patch the rule loader to return a specific rule so we don't depend on the full gzip list
    mock_rules = [
        {
            "name": "allocate memory (VirtualAlloc)",
            "namespace": "host-interaction/os/memory",
            "category": "host-interaction",
            "apis": ["VirtualAlloc"],
            "strings": [],
            "substrings": [],
        },
        {
            "name": "contain URL",
            "namespace": "communication/http",
            "category": "communication",
            "apis": [],
            "strings": ["http://malicious-domain.com"],
            "substrings": [],
        }
    ]

    with patch("ida_headless_mcp.capa_rules._load_rules", return_value=mock_rules):
        result = mgr.capa_scan(binary_id)

    assert result["binary_id"] == binary_id
    assert result["matches"] == 2
    assert "categories" in result
    assert result["categories"]["host-interaction"] == 1
    assert result["categories"]["communication"] == 1

    # Verify matched capabilities and context
    capabilities = {c["rule"]: c for c in result["capabilities"]}
    assert "allocate memory (VirtualAlloc)" in capabilities
    assert "contain URL" in capabilities

    # Check context in VirtualAlloc capability
    alloc_cap = capabilities["allocate memory (VirtualAlloc)"]
    assert len(alloc_cap["context"]) == 1
    ctx = alloc_cap["context"][0]
    assert ctx["name"] == "sub_1000"
    assert ctx["address"] == "0x1000"
    assert ctx["size"] == 100
    assert "GetProcAddress" in ctx["other_callees"]


def test_classify_behavior_success():
    """Verify that classify_behavior correctly maps APIs using data/api_categories.json."""
    mgr = IDABinarySessionManager.__new__(IDABinarySessionManager)
    binary_id = "b_test_binary"
    mgr._active_binary_id = binary_id
    mgr._require = lambda bid: mgr._records[bid]

    mgr._records = {
        binary_id: BinaryRecord(
            binary_id=binary_id,
            path=Path("fake_binary.exe"),
            sha256="fake_sha",
            size_bytes=1000,
            format="PE",
            arch="x64",
            bits=64,
            entry_points=[],
            function_count=1,
            segment_count=1,
            imports_count=1,
            exports_count=0,
            strings_count=1,
            mitigations={},
            sections=[],
            active=False,
            root_filename="fake_binary.exe",
            analysis_ready=True,
        )
    }

    # Create mock index with some callees
    e1 = FunctionIndexEntry(
        address=0x1000,
        name="sub_1000",
        size_bytes=100,
        cyclomatic_complexity=3,
        is_thunk=False,
        is_library=False,
        callers=(),
        callees=("CreateProcessW",),
        string_refs=(),
    )
    mgr._indices = {
        binary_id: FunctionIndex(entries=[e1])
    }

    # Mock lifecycle
    class StubLC:
        state = BinaryState.INDEXED

    class StubLifecycle:
        def get(self, bid):
            return StubLC()
        def _reconcile(self, lc):
            pass

    mgr._lifecycle = StubLifecycle()
    mgr._ensure_indexed = lambda bid: None

    # Stub imports
    mgr.imports = lambda bid: {
        "imports": [
            {"name": "InternetOpenUrlA", "library": "wininet.dll", "address": "0x4000", "ordinal": 0}
        ]
    }

    # Mock category database loader
    mock_categories = {
        "c2_networking": ["InternetOpenUrlA", "HttpSendRequest"],
        "process_create": ["CreateProcessW", "WinExec"]
    }

    with patch("ida_headless_mcp.api_tracer._load_categories", return_value=mock_categories):
        result = mgr.classify_behavior(binary_id)

    assert result["binary_id"] == binary_id
    assert result["categories_detected"] == 2
    assert "c2_networking" in result["behaviors"]
    assert "process_create" in result["behaviors"]
    assert result["behaviors"]["c2_networking"] == ["InternetOpenUrlA"]
    assert result["behaviors"]["process_create"] == ["CreateProcessW"]
    assert result["total_apis_matched"] == 2
