# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.function_index import FunctionIndex, FunctionIndexEntry
from reverser_belt_mcp.lifecycle import BinaryState
from reverser_belt_mcp.session import BinaryRecord, IDABinarySessionManager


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

    with patch("reverser_belt_mcp.capa_rules._load_rules", return_value=mock_rules):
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

    with patch("reverser_belt_mcp.api_tracer._load_categories", return_value=mock_categories):
        result = mgr.classify_behavior(binary_id)

    assert result["binary_id"] == binary_id
    assert result["categories_detected"] == 2
    assert "c2_networking" in result["behaviors"]
    assert "process_create" in result["behaviors"]
    assert result["behaviors"]["c2_networking"] == ["InternetOpenUrlA"]
    assert result["behaviors"]["process_create"] == ["CreateProcessW"]
    assert result["total_apis_matched"] == 2


def test_resolve_api_hashes_success():
    """Verify that resolve_api_hashes extracts constants and resolves them."""
    import json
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

    # e1 calls GetProcAddress, so it is a resolver caller
    e1 = FunctionIndexEntry(
        address=0x1000,
        name="sub_1000",
        size_bytes=100,
        cyclomatic_complexity=3,
        is_thunk=False,
        is_library=False,
        callers=(),
        callees=("GetProcAddress",),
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

    # Mock decompile cache file lookup
    class MockPath:
        def __init__(self, exists_val: bool, content: str):
            self._exists = exists_val
            self._content = content
        def exists(self):
            return self._exists
        def read_text(self, encoding="utf-8"):
            return self._content

    # API hashes database contains e.g. djb2 hash for "VirtualAlloc" (0x38bf6122)
    # Let's verify with the real database or mock resolve_api_hashes
    pseudocode = """
    void sub_1000() {
        // Some comments
        int hash1 = 0x38BF6122; // VirtualAlloc djb2 hash
        int hash2 = -1134426896; // 0xbc61a4f0 as signed
    }
    """
    mock_json = json.dumps({"pseudocode": pseudocode})
    mgr._cache_file = lambda sha, addr: MockPath(True, mock_json)

    # We mock the return of the resolve_api_hashes in api_hashes
    mock_resolved = {
        'resolved_count': 1,
        'resolved': [
            {'hash': '0x38bf6122', 'api': 'VirtualAlloc', 'algorithm': 'djb2'}
        ]
    }

    with patch("reverser_belt_mcp.api_hashes.resolve_api_hashes", return_value=mock_resolved):
        result = mgr.resolve_api_hashes(binary_id)

    assert result["binary_id"] == binary_id
    assert result["resolved_count"] == 1
    assert result["functions_scanned"] == 1
    assert result["resolved"][0]["api"] == "VirtualAlloc"


def test_detect_crypto_primitives_success():
    """Verify that detect_crypto_primitives detects constants in bytes, code, and strings."""
    import json

    # 1. Test the detection module directly
    from reverser_belt_mcp.detection import detect_crypto_primitives

    # Prepare input data
    data_bytes = [
        # AES S-box constant bytes
        (0x4000, bytes([0x63, 0x7C, 0x77, 0x7B] + [0x00]*252)),
    ]
    function_entries = [
        {"address": "0x1000", "name": "sub_1000", "size_bytes": 100}
    ]
    string_refs = [
        "some string containing Base64_alphabet or just custom things",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", # base64 alphabet
    ]

    # We mock decompiled_funcs with pseudocode containing constants like SHA256_K or TEA_delta
    # SHA-256 K constants: 0x428A2F98, 0x71374491
    # TEA delta constant: 0x9E3779B9
    # ChaCha20 constants: 0x61707865, 0x33207374, 0x62797465, 0x73203332
    decompiled_funcs = {
        "0x1000": """
        void sub_1000() {
            // SHA256 constants
            unsigned int k0 = 0x428A2F98;
            unsigned int k1 = 0x71374491;
            // TEA delta
            unsigned int delta = 0x9E3779B9;
            // ChaCha20 constant values
            unsigned int x0 = 0x61707865;
            unsigned int x1 = 0x33207374;
            unsigned int x2 = 0x62797465;
            unsigned int x3 = 0x73203332;
        }
        """
    }

    result = detect_crypto_primitives(data_bytes, function_entries, string_refs, decompiled_funcs)

    assert result["primitives_found"] > 0
    found_types = {p["type"] for p in result["primitives"]}
    assert "AES_S_box" in found_types or "aes_s_box" in [t.lower() for t in found_types]
    assert "TEA_delta" in found_types
    assert "SHA256_K" in found_types
    assert "ChaCha20_sigma" in found_types
    assert "Base64_alphabet" in found_types

    # 2. Test through the Session Manager Integration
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

    e1 = FunctionIndexEntry(
        address=0x1000,
        name="sub_1000",
        size_bytes=100,
        cyclomatic_complexity=3,
        is_thunk=False,
        is_library=False,
        callers=(),
        callees=(),
        string_refs=("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",),
    )
    mgr._indices = {
        binary_id: FunctionIndex(entries=[e1])
    }

    # Mock lifecycle and ensure_indexed to satisfy @requires(BinaryState.INDEXED)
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

    # Mock decompile cache lookup
    class MockPath:
        def __init__(self, exists_val: bool, content: str):
            self._exists = exists_val
            self._content = content
        def exists(self):
            return self._exists
        def read_text(self, encoding="utf-8"):
            return self._content

    mock_json = json.dumps({"pseudocode": decompiled_funcs["0x1000"]})
    mgr._cache_file = lambda sha, addr: MockPath(True, mock_json)

    # Mock lief.parse to avoid loading a real file
    class MockSection:
        def __init__(self, name, va, content, chars):
            self.name = name
            self.virtual_address = va
            self.content = content
            self.characteristics = chars

    class MockPEHeader:
        def __init__(self):
            self.imagebase = 0x400000

    class MockBinary:
        def __init__(self):
            self.optional_header = MockPEHeader()
            # AES S-box in non-writable .rdata section
            # characteristics: 0x40000000 (read) | 0x00000000 (no write)
            self.sections = [
                MockSection(".rdata", 0x1000, list(bytes([0x63, 0x7C, 0x77, 0x7B] + [0x00]*252)), 0x40000000)
            ]

    # Mock lief.parse and isinstance
    with patch("lief.parse", return_value=MockBinary()):
        # Mocking isinstance is tricky, but LIEF uses isinstance(binary, lief.PE.Binary)
        # Let's patch isinstance or mock lief.PE.Binary.
        # Since MockBinary has sections and optional_header, if we patch isinstance to return True when class is lief.PE.Binary,
        # it will work perfectly.
        original_isinstance = isinstance
        def mock_isinstance(obj, cls):
            import lief
            if cls == lief.PE.Binary and type(obj) == MockBinary:
                return True
            return original_isinstance(obj, cls)

        with patch("builtins.isinstance", mock_isinstance):
            result_mgr = mgr.detect_crypto_primitives(binary_id)

    assert result_mgr["binary_id"] == binary_id
    assert result_mgr["primitives_found"] > 0
    mgr_types = {p["type"] for p in result_mgr["primitives"]}
    assert "AES_S_box" in mgr_types
    assert "TEA_delta" in mgr_types
    assert "SHA256_K" in mgr_types
    assert "ChaCha20_sigma" in mgr_types
    assert "Base64_alphabet" in mgr_types


def test_detect_anti_analysis_success():
    """Verify that detect_anti_analysis successfully identifies evasive techniques."""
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

    # Create mock index
    e1 = FunctionIndexEntry(
        address=0x1000,
        name="sub_1000",
        size_bytes=100,
        cyclomatic_complexity=3,
        is_thunk=False,
        is_library=False,
        callers=(),
        callees=("IsDebuggerPresent",), # Anti-debug API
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
            {"name": "CreateToolhelp32Snapshot", "library": "kernel32.dll", "address": "0x4000", "ordinal": 0} # Process enumeration API
        ]
    }

    # Mock PEReader to return anti-vm strings
    class MockPEReader:
        def __init__(self, path):
            pass
        def iter_strings(self):
            return [
                {"address": "0x4010", "section": ".rdata", "encoding": "ascii", "length": 6, "value": "vmware"}, # Anti-VM string
            ]

    with patch("reverser_belt_mcp.session_detection.PEReader", MockPEReader):
        result = mgr.detect_anti_analysis(binary_id)

    assert result["binary_id"] == binary_id
    assert result["techniques_detected"] == 3 # anti_debug_api, process_enumeration, vm_detection_strings
    assert result["verdict"] == "evasive"

    techniques = {t["technique"]: t for t in result["techniques"]}
    assert "anti_debug_api" in techniques
    assert "vm_detection_strings" in techniques
    assert "process_enumeration" in techniques


def test_classify_strings_success():
    """Verify that classify_strings correctly classifies string references by format."""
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

    # Create mock index
    e1 = FunctionIndexEntry(
        address=0x1000,
        name="sub_1000",
        size_bytes=100,
        cyclomatic_complexity=3,
        is_thunk=False,
        is_library=False,
        callers=(),
        callees=(),
        string_refs=("some_function_ref_string",),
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

    # Mock PEReader to return different formats of strings
    class MockPEReader:
        def __init__(self, path):
            pass
        def iter_strings(self):
            return [
                {"address": "0x4010", "section": ".rdata", "encoding": "ascii", "length": 20, "value": "http://example.com/c2"},
                {"address": "0x4020", "section": ".rdata", "encoding": "ascii", "length": 12, "value": "192.168.1.50"},
                {"address": "0x4030", "section": ".rdata", "encoding": "ascii", "length": 15, "value": "HKLM\\Software\\Run"},
                {"address": "0x4040", "section": ".rdata", "encoding": "ascii", "length": 25, "value": "C:\\Windows\\system32\\cmd.exe"},
                {"address": "0x4050", "section": ".rdata", "encoding": "ascii", "length": 45, "value": "aGVsbG8gd29ybGQgZnJvbSBtZXRhY29kZXIgYmFzZTY0IHN0cmluZw=="},
            ]

    with patch("reverser_belt_mcp.session_detection.PEReader", MockPEReader):
        result = mgr.classify_strings(binary_id, limit=10)

    assert result["binary_id"] == binary_id
    assert result["total_unique_strings"] == 6 # 5 from PEReader + 1 from e1.string_refs
    assert result["total_classified"] == 5

    categories = result["categories"]
    assert "urls" in categories
    assert "ip_addresses" in categories
    assert "registry_paths" in categories
    assert "file_paths" in categories
    assert "base64_candidates" in categories

    assert categories["urls"] == ["http://example.com/c2"]
    assert categories["ip_addresses"] == ["192.168.1.50"]
    assert categories["registry_paths"] == ["HKLM\\Software\\Run"]
    assert categories["file_paths"] == ["C:\\Windows\\system32\\cmd.exe"]
    assert categories["base64_candidates"] == ["aGVsbG8gd29ybGQgZnJvbSBtZXRhY29kZXIgYmFzZTY0IHN0cmluZw=="]


