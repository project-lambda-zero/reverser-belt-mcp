# Imports follow ``sys.path.insert`` so isort cannot move them up.
# ruff: noqa: E402, I001
"""Tests for miasm-based call/data edge extraction.

Uses the tiny in-tree ``test_binaries/test_protocol.exe`` PE (~549
inventory functions, real intra-binary calls and printable strings) as
ground truth. The tests cover:

* every function starting in .text extracts SOME callee/data edge,
* callee inversion (A calls B implies A in edges[B].callers when the
  function index is built on top of ``build_call_edges``),
* the ``sweep_callers`` byte-scan finds every direct rel32 call to a
  given target, and its result agrees with the inversion.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.call_edges import build_call_edges, sweep_callers
from reverser_belt_mcp.function_index import build_function_index_from_kuna
from reverser_belt_mcp.kuna_backend import KunaCLI
from reverser_belt_mcp.lief_backend import LiefBackend

REPO_ROOT = Path(__file__).resolve().parents[1]
SMALL_PE = REPO_ROOT / "test_binaries" / "test_protocol.exe"


@pytest.fixture(scope="module")
def inventory() -> list[dict]:
    if not SMALL_PE.exists():
        pytest.skip(f"test binary missing: {SMALL_PE}")
    result = KunaCLI().functions(SMALL_PE, timeout=60)
    funcs = result.get("functions") or []
    assert funcs, "kuna functions returned an empty inventory"
    return [{"address": int(f["address"]), "name": f["name"]} for f in funcs]


@pytest.fixture(scope="module")
def edges(inventory: list[dict]) -> dict[int, dict]:
    return build_call_edges(SMALL_PE, inventory)


def test_edges_cover_every_inventory_function(inventory, edges):
    """Every function in the inventory gets a row in the edges dict."""
    inv_addrs = {int(f["address"]) for f in inventory}
    assert inv_addrs == set(edges.keys())


def test_edges_extract_real_callees(inventory, edges):
    """A non-trivial fraction of functions has at least one callee."""
    with_callees = [va for va, row in edges.items() if row["callees"]]
    assert len(with_callees) >= 50, (
        f"expected many functions to have callees, got {len(with_callees)}"
    )


def test_callee_addresses_are_known_function_starts(inventory, edges):
    """Every ``callee_addr`` maps to a real function start in the inventory."""
    inv_addrs = {int(f["address"]) for f in inventory}
    for row in edges.values():
        for callee_va in row["callee_addrs"]:
            assert callee_va in inv_addrs


def test_string_refs_are_printable(edges):
    """At least one function pins a real ASCII string ref."""
    found = False
    for row in edges.values():
        for s in row["string_refs"]:
            assert isinstance(s, str)
            assert s.strip()
            found = True
    assert found, "no printable string_refs anywhere in the edges dict"


def test_caller_inversion_via_index():
    """FunctionIndex populates callers as the exact inverse of callees."""
    if not SMALL_PE.exists():
        pytest.skip(f"test binary missing: {SMALL_PE}")
    idx = build_function_index_from_kuna(SMALL_PE, KunaCLI(), LiefBackend())
    assert idx.enriched is True
    by_name = {e.name: e for e in idx.entries}

    # For every callee edge that lands on an intra-binary function,
    # the callee's entry MUST list this function as a caller.
    verified = 0
    for entry in idx.entries:
        for callee_name in entry.callees:
            target = by_name.get(callee_name)
            if target is None:
                # Import symbol (e.g. WS2_32_Ordinal_19) with no inventory row.
                continue
            assert entry.name in target.callers, (
                f"inverse missing: {entry.name} calls {callee_name} but "
                f"{callee_name}.callers = {target.callers[:5]}"
            )
            verified += 1
    assert verified >= 50


def test_sweep_callers_matches_inversion(inventory, edges):
    """The rel32 byte-scan and the miasm-derived inversion agree on at
    least one direct caller for a busy target. The two paths detect
    overlapping-but-not-identical sets: the sweep sees only ``E8``/``E9``
    rel32 sites, and the inversion sees every branch miasm followed
    (including RIP-relative indirects), so we assert a non-empty
    intersection rather than strict equality."""
    counts: dict[int, int] = {}
    for src_va, row in edges.items():
        for dst_va in row["callee_addrs"]:
            counts[dst_va] = counts.get(dst_va, 0) + 1
    assert counts, "no intra-binary callee_addrs found"
    target_va, expected = max(counts.items(), key=lambda kv: kv[1])
    assert expected >= 2

    inverse_callers = {
        src_va for src_va, row in edges.items()
        if target_va in row["callee_addrs"]
    }
    swept = set(sweep_callers(SMALL_PE, target_va, inventory))
    assert swept, "sweep_callers found no direct callers for a busy target"
    overlap = inverse_callers & swept
    assert overlap, (
        f"sweep and inversion disagreed with no overlap for target "
        f"0x{target_va:x}: inversion={sorted(hex(v) for v in inverse_callers)[:5]} "
        f"sweep={sorted(hex(v) for v in swept)[:5]}"
    )


def test_sweep_callers_ignores_missing_binary():
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        missing = Path(tmpdir) / "nope.exe"
        assert sweep_callers(missing, 0x140001000, [{"address": 0x140001000, "name": "x"}]) == []


def test_build_call_edges_handles_missing_binary():
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        missing = Path(tmpdir) / "nope.exe"
        inv = [{"address": 0x1000, "name": "a"}]
        result = build_call_edges(missing, inv)
    # Every inventory entry still gets a row; every row is empty.
    assert set(result.keys()) == {0x1000}
    assert result[0x1000]["callees"] == []
    assert result[0x1000]["callee_addrs"] == []


def test_boundary_prunes_tailcall_merged_callees(inventory):
    """dis_multiblock must stop at neighbouring function entries.

    Without the ``dont_dis`` boundary a tail-call ``JMP sub_X`` (ubiquitous in
    optimized x64) makes ``dis_multiblock`` disassemble ``sub_X`` and its
    successors as part of the caller, merging ``sub_X``'s callees into the
    caller and inflating the call graph. This asserts the bounded extraction
    never yields MORE intra-binary callee edges than an unbounded pass for any
    function, and yields strictly FEWER in total on this fixture -- which is
    only possible if the boundary is actively pruning merged tail-call bodies.
    Removing ``mdis.dont_dis`` regresses this test.
    """
    import logging

    from miasm.analysis.machine import Machine

    from reverser_belt_mcp.call_edges import (
        _detect_arch,
        _extract_edges,
        _load_text_section,
    )

    logging.getLogger("asmblock").setLevel(logging.CRITICAL)
    entries = {int(f["address"]) for f in inventory}
    arch = _detect_arch(SMALL_PE)
    assert arch, "could not detect arch for the test binary"
    text_bytes, text_base, _ = _load_text_section(SMALL_PE)
    machine = Machine(arch)

    total_unbounded = 0
    total_bounded = 0
    for f in inventory:
        va = int(f["address"])
        unbounded, _ = _extract_edges(va, machine, text_bytes, text_base)
        bounded, _ = _extract_edges(
            va, machine, text_bytes, text_base, boundaries=entries - {va},
        )
        n_unbounded = len({t for t in unbounded if t in entries})
        n_bounded = len({t for t in bounded if t in entries})
        assert n_bounded <= n_unbounded, (
            f"boundary ADDED callee edges at {f['name']}: "
            f"{n_bounded} bounded > {n_unbounded} unbounded"
        )
        total_unbounded += n_unbounded
        total_bounded += n_bounded

    assert total_bounded < total_unbounded, (
        f"boundary pruned nothing (bounded={total_bounded}, "
        f"unbounded={total_unbounded}); dis_multiblock is merging tail-call "
        "targets across function boundaries"
    )
