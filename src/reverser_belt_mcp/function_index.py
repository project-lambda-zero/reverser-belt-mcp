from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .call_edges import build_call_edges

if TYPE_CHECKING:
    from .kuna_backend import KunaCLI
    from .lief_backend import LiefBackend

# Inventory-first index tuning. The `kuna functions` discovery pass is cheap
# (~8s for a ~15k-function 3.5 MB image), so it is the authoritative source of
# the function set. Call-graph, callee-address, data-ref, and string-ref edges
# are then extracted by disassembling each function with miasm on the .text
# section bytes -- bounded per function, safe to skip on failure, and much
# faster than the retired whole-binary kuna decompile-all path. The ceiling
# only exists so that pathological inventories cannot exhaust memory while
# building the edges dict; the miasm pass itself is wall-clock capped.
_INVENTORY_TIMEOUT_S = 180        # `kuna functions` inventory ceiling
_ENRICH_MAX_ENV = "REVERSER_BELT_INDEX_ENRICH_MAX"
_ENRICH_MAX_DEFAULT = 50000       # above this, index on the inventory alone

__all__ = [
    "FunctionIndexEntry",
    "FunctionIndex",
    "build_function_index_from_kuna",
]


@dataclass(frozen=True, slots=True)
class FunctionIndexEntry:
    address: int
    name: str
    size_bytes: int
    cyclomatic_complexity: int
    is_thunk: bool
    is_library: bool
    callers: tuple[str, ...]
    callees: tuple[str, ...]
    string_refs: tuple[str, ...]
    structure_hash: str = ""


@dataclass(slots=True)
class FunctionIndex:
    entries: list[FunctionIndexEntry]
    # In-memory only: True when call-graph/string edges were built. Derived on
    # load (never persisted) so the on-disk format stays a bare entry list that
    # every existing index.json reader understands.
    enriched: bool = field(default=True)

    def save(self, path: Path) -> None:
        """Persist the index to a JSON file.

        Args:
            path: Destination file path. Parent directories are created if missing.
        """
        data = [_entry_to_json(e) for e in self.entries]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, separators=(',', ':')), encoding='utf-8')

    @classmethod
    def load(cls, path: Path) -> FunctionIndex:
        """Load an index from a JSON file written by ``save``.

        Args:
            path: Source file path.

        Returns:
            The deserialized ``FunctionIndex``.
        """
        raw = json.loads(path.read_text(encoding='utf-8'))
        entries = [
            FunctionIndexEntry(
                address=int(r['address'], 16),
                name=r['name'],
                size_bytes=r['size_bytes'],
                cyclomatic_complexity=r['cyclomatic_complexity'],
                is_thunk=r['is_thunk'],
                is_library=r['is_library'],
                callers=tuple(r['callers']),
                callees=tuple(r['callees']),
                string_refs=tuple(r['string_refs']),
            )
            for r in raw
        ]
        # An inventory-only index has no call edges anywhere; a decompile-enriched
        # index does. Derive the flag so callers can report the distinction.
        enriched = any(e.callees or e.callers for e in entries)
        return cls(entries=entries, enriched=enriched)

    def lookup(self, name: str) -> dict[str, Any] | None:
        """Look up a function by name, returning its entry as a dict or None."""
        name_lower = name.lower()
        for entry in self.entries:
            if entry.name.lower() == name_lower:
                return _entry_to_json(entry)
        return None

    def query(
        self,
        *,
        name_pattern: str = "",
        callers_of: list[str] | None = None,
        called_by: list[str] | None = None,
        min_size_bytes: int = 0,
        max_size_bytes: int | None = None,
        min_complexity: int = 0,
        max_complexity: int | None = None,
        has_string_ref_matching: str = "",
        imports_only: bool = False,
        exclude_thunks: bool = False,
        exclude_libraries: bool = False,
        order_by: str = "name",
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Filter and paginate function index entries."""
        rows = self.entries
        np = name_pattern.lower().strip()
        string_match = has_string_ref_matching.lower().strip()
        callers_of_set = {x.lower() for x in callers_of or [] if str(x).strip()}
        called_by_set = {x.lower() for x in called_by or [] if str(x).strip()}

        filtered: list[FunctionIndexEntry] = []
        for entry in rows:
            if np and np not in entry.name.lower():
                continue
            if min_size_bytes and entry.size_bytes < min_size_bytes:
                continue
            if max_size_bytes is not None and entry.size_bytes > max_size_bytes:
                continue
            if min_complexity and entry.cyclomatic_complexity < min_complexity:
                continue
            if max_complexity is not None and entry.cyclomatic_complexity > max_complexity:
                continue
            if exclude_thunks and entry.is_thunk:
                continue
            if exclude_libraries and entry.is_library:
                continue
            if imports_only and not entry.is_library:
                continue
            if callers_of_set and not any(callee.lower() in callers_of_set for callee in entry.callees):
                continue
            if called_by_set and not any(caller.lower() in called_by_set for caller in entry.callers):
                continue
            if string_match and not any(string_match in s.lower() for s in entry.string_refs):
                continue
            filtered.append(entry)

        filtered.sort(key=_sort_key(order_by))
        total = len(filtered)
        page = filtered[offset : offset + limit]
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "functions": [_entry_to_json(e) for e in page],
        }


def build_function_index_from_kuna(
    binary_path: str | Path,
    kuna_cli: KunaCLI,
    lief_backend: LiefBackend,
    *,
    enrich: bool | None = None,
    enrich_max_functions: int | None = None,
) -> FunctionIndex:
    """Build a function index, inventory-first.

    The authoritative function set comes from the cheap ``kuna functions``
    discovery pass (address + name for every function), which returns in
    seconds even for multi-thousand-function images. Call-graph, callee-
    address, data-ref, and string-ref edges are then extracted by
    disassembling each function with miasm on the ``.text`` section bytes
    -- bounded per function and safe to skip on failure. See
    ``call_edges.build_call_edges`` for the extraction contract and the
    ``REVERSER_BELT_EDGE_BUILD_TIMEOUT_S`` wall-clock cap. Above
    ``enrich_max_functions`` (default from ``REVERSER_BELT_INDEX_ENRICH_MAX``)
    the index skips enrichment and stays inventory-only.

    Args:
        enrich: Force enrichment on/off. Default (``None``) auto-decides from
            the function count against ``enrich_max_functions``.
        enrich_max_functions: Function-count ceiling for auto-enrichment.
            Defaults to the ``REVERSER_BELT_INDEX_ENRICH_MAX`` env value.
    """
    path = Path(binary_path)
    if not path.is_file():
        raise FileNotFoundError(f"Binary not found: {path}")

    # 1. Authoritative inventory (fast; every function a whole-binary run
    #    would decompile). This alone makes list/search/resolve/size work.
    inventory: list[dict[str, Any]] = []
    try:
        inv = kuna_cli.functions(path, timeout=_INVENTORY_TIMEOUT_S)
        if isinstance(inv, dict) and isinstance(inv.get("functions"), list):
            inventory = inv["functions"]
    except Exception:
        inventory = []

    # 2. Decide whether to run the miasm edge-extraction pass. The pass is
    #    wall-clock capped internally, so the only reason to skip it is a
    #    pathologically large inventory whose edges dict alone would balloon
    #    memory. That ceiling is env-controlled.
    ceiling = (
        enrich_max_functions
        if enrich_max_functions is not None
        else int(os.environ.get(_ENRICH_MAX_ENV, str(_ENRICH_MAX_DEFAULT)))
    )
    do_enrich = enrich if enrich is not None else (0 < len(inventory) <= ceiling)

    # Sort functions by address to compute size by offset difference
    kuna_funcs = sorted(inventory, key=lambda f: f.get("address", 0))

    # Get imports and segments to identify library/thunk stubs and to size
    # each function against its enclosing section.
    try:
        imports = lief_backend.get_imports(path)
    except Exception:
        imports = []
    try:
        segments = lief_backend.get_segments(path)
    except Exception:
        segments = []

    import_names = {imp["name"].lower() for imp in imports if imp.get("name")}

    # 3. Miasm edge extraction. Returns per-function callees/callee_addrs/
    #    data_refs/string_refs. Every function in kuna_funcs gets a row.
    edges: dict[int, dict[str, Any]] = {}
    enriched = False
    if do_enrich and kuna_funcs:
        try:
            edges = build_call_edges(path, kuna_funcs, lief_backend=lief_backend)
            enriched = any(row.get("callees") or row.get("callee_addrs") for row in edges.values())
        except Exception:
            edges = {}
            enriched = False

    # Populate inverse callers mapping from the callee edges.
    addr_to_name: dict[int, str] = {}
    for f in kuna_funcs:
        addr = int(f.get("address") or 0)
        name = f.get("name")
        if addr and name:
            addr_to_name.setdefault(addr, name)

    func_callers: dict[str, set[str]] = {name: set() for name in addr_to_name.values()}
    for caller_addr, row in edges.items():
        caller_name = addr_to_name.get(caller_addr)
        if not caller_name:
            continue
        for callee in row.get("callees") or ():
            if callee in func_callers:
                func_callers[callee].add(caller_name)

    entries: list[FunctionIndexEntry] = []
    for idx, f in enumerate(kuna_funcs):
        addr = f.get("address", 0)
        name = f.get("name", f"sub_{addr:x}")

        # Calculate size_bytes via segment boundaries and next function address
        sec_end = None
        for seg in segments:
            seg_start = seg.get("virtual_address", 0)
            seg_size = seg.get("virtual_size", 0)
            if seg_start <= addr < seg_start + seg_size:
                sec_end = seg_start + seg_size
                break

        next_addr = None
        if idx + 1 < len(kuna_funcs):
            next_addr = kuna_funcs[idx + 1].get("address", 0)

        if next_addr is not None and next_addr > addr:
            if sec_end is not None and sec_end > addr:
                size_bytes = min(next_addr - addr, sec_end - addr)
            else:
                size_bytes = next_addr - addr
        else:
            if sec_end is not None and sec_end > addr:
                size_bytes = sec_end - addr
            else:
                size_bytes = 0

        if size_bytes < 0:
            size_bytes = 0

        name_lower = name.lower()
        # Heuristics for thunks and library functions
        is_thunk = (
            name_lower.startswith("j_") or
            name_lower.startswith("__imp_") or
            name_lower.endswith("@plt") or
            "thunk" in name_lower
        )
        is_library = (
            is_thunk or
            name_lower in import_names or
            name_lower.startswith("_") or
            name_lower in {"maincrtstartup", "wmaincrtstartup", "dllmaincrtstartup", "tmaincrtstartup"}
        )

        row = edges.get(int(addr), {})
        callers_tuple = tuple(sorted(func_callers.get(name, [])))
        callees_tuple = tuple(sorted(row.get("callees") or ()))
        strings_tuple = tuple(sorted(row.get("string_refs") or ()))

        entries.append(
            FunctionIndexEntry(
                address=addr,
                name=name,
                size_bytes=size_bytes,
                cyclomatic_complexity=1,  # baseline complexity
                is_thunk=is_thunk,
                is_library=is_library,
                callers=callers_tuple,
                callees=callees_tuple,
                string_refs=strings_tuple,
            )
        )

    return FunctionIndex(entries=entries, enriched=enriched)


def _sort_key(order_by: str):
    if order_by == "size_desc":
        return lambda e: (-e.size_bytes, e.name)
    if order_by == "complexity_desc":
        return lambda e: (-e.cyclomatic_complexity, e.name)
    if order_by == "callers_desc":
        return lambda e: (-len(e.callers), e.name)
    if order_by == "callees_desc":
        return lambda e: (-len(e.callees), e.name)
    if order_by == "strings_desc":
        return lambda e: (-len(e.string_refs), e.name)
    return lambda e: e.name.lower()


def _entry_to_json(entry: FunctionIndexEntry) -> dict[str, Any]:
    return {
        "address": f"0x{entry.address:x}",
        "name": entry.name,
        "size_bytes": entry.size_bytes,
        "cyclomatic_complexity": entry.cyclomatic_complexity,
        "is_thunk": entry.is_thunk,
        "is_library": entry.is_library,
        "callers_count": len(entry.callers),
        "callees_count": len(entry.callees),
        "string_refs_count": len(entry.string_refs),
        "callers": list(entry.callers),
        "callees": list(entry.callees),
        "string_refs": list(entry.string_refs),
    }
