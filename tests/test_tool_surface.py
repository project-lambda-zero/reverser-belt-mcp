# ruff: noqa: E402, I001
"""Regression guard for the 84-tool MCP surface.

The AILA vulnerability-research consumer validates the tool schema returned by
``GET /tools`` and reads the count from ``GET /health``. Removing, renaming, or
failing to register a tool silently breaks that schema validation. This module
freezes the exact set of tool names and asserts the HTTP enumeration matches, so
any drift (including accidental drops during IDA removal) fails a unit test
instead of surfacing as a broken contract at runtime.

The HTTP layer enumerates ``mcp._tool_manager._tools`` dynamically, so
``GET /health`` and ``GET /tools`` can never disagree with the registrations;
the load-bearing invariant this file protects is that the registered set stays
exactly the expected 84 names.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp import server
from reverser_belt_mcp.http_api import create_app

# Frozen contract: the complete MCP tool surface consumed by AILA. Editing this
# set is an intentional API change and must be paired with an updated consumer.
EXPECTED_TOOLS: frozenset[str] = frozenset({
    "assess_exploitability",
    "batch_cff_scan",
    "batch_decompile",
    "binary_metadata",
    "binary_survey",
    "build_call_tree",
    "call_chain",
    "call_graph",
    "capa_scan",
    "checksec",
    "classify_behavior",
    "classify_strings",
    "close_binary",
    "constrained_reachability",
    "cross_binary_similarity",
    "decompile",
    "decrypt_binary_strings",
    "decrypt_function_strings",
    "def_use",
    "deflat_function",
    "detect_anti_analysis",
    "detect_control_flow_obfuscation",
    "detect_crypto_primitives",
    "detect_dynamic_resolution",
    "detect_library_functions",
    "detect_obfuscation",
    "detect_protocol_state_machine",
    "detect_stack_strings",
    "diff_binary",
    "diff_function",
    "diff_survey",
    "disassemble_function",
    "emulate_concrete",
    "entropy_analysis",
    "exports",
    "find_api_call_sites",
    "find_paths",
    "find_similar_functions",
    "generate_yara_rule",
    "get_generation",
    "get_microcode",
    "get_string_at",
    "hexrays_warnings",
    "imports",
    "interprocedural_taint",
    "list_binaries",
    "list_functions",
    "list_strings",
    "miasm_disassemble",
    "miasm_emulate",
    "miasm_lift_ir",
    "miasm_simplify_expression",
    "open_binary",
    "patch_assemble",
    "patch_bytes",
    "patch_cff",
    "path_feasibility",
    "poll_analysis",
    "poll_mutation",
    "prove_bounds_sufficient",
    "prove_equivalence",
    "prove_overflow",
    "prove_predicate_opaque",
    "pseudocode_slice_view",
    "query_ctree",
    "read_memory",
    "recover_cfg",
    "recover_class_hierarchy",
    "rename_function",
    "rename_variable",
    "resolve_api_hashes",
    "search_pattern",
    "segments",
    "set_comment",
    "set_function_type",
    "set_variable_type",
    "stack_frame",
    "trace_dataflow",
    "trace_hash_xrefs",
    "value_ranges",
    "verify_capabilities",
    "worker_status",
    "xrefs_from",
    "xrefs_to",
})

TOOL_COUNT = 84


def _client() -> TestClient:
    """Build a TestClient without entering the lifespan.

    Instantiating TestClient without the ``with`` context skips app startup, so
    the ``_Frontend`` singleton (cache dir, lifecycle recovery) is never warmed.
    The ``/health`` and ``/tools`` handlers are pure enumeration and need none of
    that state, keeping this test hermetic.
    """
    return TestClient(create_app())


def test_expected_set_size_is_84() -> None:
    """The frozen contract itself must enumerate exactly 84 unique names."""
    assert len(EXPECTED_TOOLS) == TOOL_COUNT


def test_registered_tools_match_expected_set() -> None:
    """Every ``@mcp.tool()`` registration is accounted for, with no extras."""
    registered = set(server.mcp._tool_manager._tools)  # noqa: SLF001
    missing = EXPECTED_TOOLS - registered
    unexpected = registered - EXPECTED_TOOLS
    assert not missing, f"tools declared in contract but not registered: {sorted(missing)}"
    assert not unexpected, f"tools registered but absent from contract: {sorted(unexpected)}"
    assert len(registered) == TOOL_COUNT


def test_health_reports_tool_count() -> None:
    """``GET /health`` reports ok with the full tool count (PRD A-7)."""
    resp = _client().get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "tools": TOOL_COUNT}


def test_tools_endpoint_lists_full_surface() -> None:
    """``GET /tools`` enumerates all 84 tools with schema fields (PRD A-8)."""
    resp = _client().get("/tools")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == TOOL_COUNT
    names = {entry["name"] for entry in body}
    assert names == EXPECTED_TOOLS
    for entry in body:
        assert set(entry) >= {"name", "description", "parameters"}
        assert entry["parameters"], f"{entry['name']} exposes no parameter schema"


def test_every_tool_has_post_route() -> None:
    """Each tool is reachable at ``POST /tools/<name>`` for MCP schema parity."""
    app = create_app()
    post_tool_routes = {
        getattr(route, "path", "").removeprefix("/tools/")
        for route in app.routes
        if getattr(route, "path", "").startswith("/tools/")
        and "POST" in (getattr(route, "methods", None) or set())
    }
    assert post_tool_routes == EXPECTED_TOOLS
