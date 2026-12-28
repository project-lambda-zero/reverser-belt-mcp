"""Unified binary worker -- owns one .i64, processes all requests.

One worker per binary. Spawned by the lifecycle manager when the .i64
is ready. Watches request_queue.jsonl for work, processes it, writes
results to the shared cache directory.

The MCP server never invokes the decompiler in-process. Only workers do.

Usage:
    python -m reverser_belt_mcp.binary_worker \\
        --sha256 <hash> --cache-dir <path> --idle-timeout 900
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

__all__: list[str] = []

QUEUE_FILENAME = "request_queue.jsonl"
POLL_INTERVAL = 0.3
HEARTBEAT_INTERVAL = 2.0  # seconds between heartbeat writes


def _atomic_write(path: Path, data: str) -> None:
    """Write data to path atomically via tmp+replace."""
    tmp = path.with_suffix('.tmp')
    tmp.write_text(data, encoding='utf-8')
    os.replace(tmp, path)


# Global mutable phase -- the heartbeat thread reads this to know what to write
_current_phase: str = "starting"
_current_request: str = ""


def _write_heartbeat(sha_dir: Path, status: str, current_request: str = "") -> None:
    """Write worker heartbeat -- proves liveness to the server."""
    hb = {
        "pid": __import__("os").getpid(),
        "timestamp": time.time(),
        "status": status,
        "current_request": current_request,
    }
    try:
        (sha_dir / "worker_heartbeat.json").write_text(
            json.dumps(hb, separators=(',', ':')), encoding="utf-8",
        )
    except OSError as exc:
        print(f"[heartbeat] WRITE FAILED: {exc}", file=sys.stderr, flush=True)


def _write_error(sha_dir: Path, req_type: str, error: str, detail: str = "") -> None:
    """Persist a request processing error so the server can report it."""
    err = {
        "timestamp": time.time(),
        "type": req_type,
        "error": error,
        "detail": detail[:500],
    }
    err_dir = sha_dir / "errors"
    err_dir.mkdir(parents=True, exist_ok=True)
    err_file = err_dir / f"{req_type}_{int(time.time())}.json"
    try:
        err_file.write_text(json.dumps(err, separators=(',', ':')), encoding="utf-8")
    except OSError:
        pass  # Error report write is best-effort; cannot recurse into _write_error if it itself fails



def _heartbeat_thread(sha_dir: Path, stop_event: threading.Event) -> None:
    """Background thread that writes heartbeat every 2s using global phase."""
    global _current_phase, _current_request
    print(f"[heartbeat] thread started for {sha_dir.name[:12]}", file=sys.stderr, flush=True)
    while not stop_event.is_set():
        _write_heartbeat(sha_dir, _current_phase, _current_request)
        stop_event.wait(HEARTBEAT_INTERVAL)


def run_worker(sha256: str, cache_dir: Path, idle_timeout: int = 900) -> None:
    """Run the worker loop: open the .i64, process queued requests, write cache.

    Args:
        sha256: SHA-256 of the binary; identifies its cache subdirectory.
        cache_dir: Root cache directory containing per-binary subdirs.
        idle_timeout: Seconds without activity before the worker exits.
    """
    print(f"[worker] STARTED sha={sha256[:12]} cache_dir={cache_dir}", file=sys.stderr, flush=True)
    sha_dir = cache_dir / sha256
    workspace = sha_dir / "workspace"
    queue_path = sha_dir / QUEUE_FILENAME

    # Find the binary in workspace -- any file that is not an analysis
    # artifact. Mirrors lifecycle._start_analysis's own filter so .dll and
    # .sys targets index on Windows, not just .exe. The prior Windows-only
    # "*.exe" glob silently failed every DLL/driver target with
    # "No binary found in workspace".
    candidates = [f for f in workspace.iterdir() if f.is_file()]
    # Exclude analysis artifact files
    candidates = [f for f in candidates if f.suffix.lower() not in
                  (".i64", ".idb", ".asm", ".id0", ".id1", ".id2", ".nam", ".til",
                   ".json", ".jsonl", ".log", ".processing")]
    if not candidates:
        _update_state(sha_dir, error="No binary found in workspace")
        sys.exit(1)
    binary_path = candidates[0]

    # Start background heartbeat thread -- writes every 2s regardless of main thread
    global _current_phase, _current_request
    _current_phase = "bootstrapping_kuna"
    stop_heartbeat = threading.Event()
    hb_thread = threading.Thread(
        target=_heartbeat_thread, args=(sha_dir, stop_heartbeat), daemon=True,
    )
    hb_thread.start()

    # Initialize Kuna and LIEF
    src_dir = Path(__file__).resolve().parent.parent
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    from reverser_belt_mcp.kuna_backend import KunaCLI
    from reverser_belt_mcp.lief_backend import LiefBackend

    try:
        kuna_cli = KunaCLI()
        # Verify kuna binary is found/accessible
        kuna_path = kuna_cli.kuna_path
        print(f"[worker] Kuna backend initialized. Path: {kuna_path}", file=sys.stderr, flush=True)
    except Exception as exc:
        _update_state(sha_dir, error=f"Kuna initialization failed: {exc}")
        stop_heartbeat.set()
        sys.exit(1)

    lief_backend = LiefBackend()

    # Build index if not cached -- using Kuna and LIEF via cache_generator
    index_path = sha_dir / 'index.json'
    if not index_path.exists():
        _current_phase = 'building_index'
        print('[worker] building index and cache...', file=sys.stderr, flush=True)
        try:
            from reverser_belt_mcp.cache_generator import generate_cache
            generate_cache(binary_path, cache_dir, sha256, kuna_cli, lief_backend)
            print('[worker] index and cache generated successfully', file=sys.stderr, flush=True)
        except Exception as exc:
            print(f'[worker] cache generation FAILED (continuing): {exc}',
                  file=sys.stderr, flush=True)
            _update_state(sha_dir, error=f'Cache generation failed: {exc}')

    # Load function count from the index
    index_data = _load_index_data(sha_dir)
    func_count = len(index_data)

    # Transition to INDEXED or READY state
    if index_path.exists():
        _update_state(sha_dir, state='INDEXED', function_count=func_count,
                      worker_pid=__import__("os").getpid())
    else:
        _update_state(sha_dir, state='READY', function_count=func_count,
                      worker_pid=__import__("os").getpid())

    # Main loop: process requests from queue
    _current_phase = "idle"
    print("[worker] entering main loop", file=sys.stderr, flush=True)
    decompile_dir = sha_dir / "decompile"
    decompile_dir.mkdir(parents=True, exist_ok=True)
    results_dir = sha_dir / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    patterns_dir = sha_dir / "patterns"
    patterns_dir.mkdir(parents=True, exist_ok=True)
    write_results_dir = sha_dir / "write_results"
    write_results_dir.mkdir(parents=True, exist_ok=True)
    write_queue_path = sha_dir / "write_queue.jsonl"

    from reverser_belt_mcp.mutations import Generation

    gen = Generation(sha_dir)
    last_activity = time.monotonic()

    # Recover orphaned .processing files from prior crash
    for queue_name in ('request_queue', 'write_queue'):
        orphan = sha_dir / f'{queue_name}.processing'
        original = sha_dir / f'{queue_name}.jsonl'
        if orphan.exists():
            try:
                if not original.exists():
                    # No live queue -- just rename back (atomic)
                    orphan.rename(original)
                else:
                    # Live queue exists -- merge orphaned entries via tmp
                    merged = orphan.read_text(encoding='utf-8')
                    existing = original.read_text(encoding='utf-8')
                    tmp = sha_dir / f'{queue_name}.merged.tmp'
                    tmp.write_text(merged + existing, encoding='utf-8')
                    os.replace(tmp, original)
                    orphan.unlink(missing_ok=True)
                print(f'[worker] recovered orphaned {queue_name}.processing',
                      file=sys.stderr, flush=True)
            except OSError:
                pass  # best-effort recovery

    while True:
        if time.monotonic() - last_activity > idle_timeout:
            _current_phase = "exiting_idle"
            time.sleep(HEARTBEAT_INTERVAL + 0.5)
            break

        processed = False
        had_mutations = _consume_queue(
            write_queue_path,
            lambda req: _handle_mutation(req, sha_dir, gen, write_results_dir, decompile_dir),
            sha_dir,
        )
        if had_mutations:
            processed = True
        processed |= _consume_queue(
            queue_path,
            lambda req: _dispatch_request(
                req, sha_dir, decompile_dir, patterns_dir, results_dir, gen,
            ),
            sha_dir,
        )
        if processed:
            last_activity = time.monotonic()
        else:
            time.sleep(POLL_INTERVAL)


def _consume_queue(queue_path: Path, handler, sha_dir: Path) -> bool:
    """Read and consume a JSONL queue, calling handler per entry.

    On error: persists the error to sha_dir/errors/ so the server can report it.
    Never silently swallows exceptions.
    """
    if not queue_path.exists():
        return False
    # Atomic consume: rename to .processing, then read.
    # If server appends between rename and read, the append creates a NEW file
    # at the original path -- no data loss.
    processing = queue_path.with_suffix('.processing')
    try:
        queue_path.rename(processing)
    except (OSError, FileNotFoundError):
        return False  # another consumer grabbed it, or file vanished
    try:
        raw = processing.read_text(encoding='utf-8').strip()
        processing.unlink(missing_ok=True)
        if not raw:
            return False
    except OSError:
        return False
    for line in raw.splitlines():
        try:
            req = json.loads(line)
            req_type = req.get("type", "unknown")
            global _current_phase, _current_request
            _current_phase = f"processing:{req_type}"
            _current_request = req_type
            handler(req)
            _current_phase = "idle"
            _current_request = ""
        except (RuntimeError, OSError, ValueError, TypeError, KeyError,
                MemoryError, AttributeError, IndexError) as exc:
            # Log and continue -- one bad request must not kill the worker.
            # SystemExit and KeyboardInterrupt propagate normally.
            _current_phase = 'idle'
            _current_request = ''
            req_type = 'unknown'
            try:
                req_type = json.loads(line).get('type', 'unknown')
            except (ValueError, AttributeError):
                pass  # malformed line
            _write_error(sha_dir, req_type, str(exc), __import__('traceback').format_exc())
            print(f'[binary_worker] {req_type} FAILED: {exc}', file=sys.stderr, flush=True)
    return True


def _dispatch_request(req, sha_dir, decompile_dir, patterns_dir, results_dir, gen):
    """Route a read request to the appropriate handler."""
    req_type = req.get("type", "")
    g = gen.read()
    if req_type == "decompile":
        _handle_decompile(req, decompile_dir, g)
    elif req_type == "search_pattern":
        _handle_search_pattern(req, sha_dir, patterns_dir, g)
    else:
        _handle_tool(req, sha_dir, results_dir, g)


def _handle_decompile(req, decompile_dir, current_gen):
    """Decompile one function, write to cache with generation stamp."""
    target = req.get("target", "")
    ea = _resolve(target, decompile_dir.parent)
    if ea is None:
        return
    cache_file = decompile_dir / f"0x{ea:x}.json"
    if cache_file.exists():
        return

    try:
        binary_path = _find_binary_path(decompile_dir.parent)
        index_data = _load_index_data(decompile_dir.parent)
        func_entry = None
        for item in index_data:
            addr_str = item.get("address", "")
            if addr_str.startswith("0x") and int(addr_str, 16) == ea:
                func_entry = item
                break

        name = func_entry.get("name", f"sub_{ea:x}") if func_entry else f"sub_{ea:x}"
        size_bytes = func_entry.get("size_bytes", 0) if func_entry else 0

        from reverser_belt_mcp.kuna_backend import KunaCLI
        kuna = KunaCLI()
        pseudocode = kuna.decompile_function(binary_path, ea)

        lines = pseudocode.splitlines()
        max_lines = req.get('max_lines', 200)
        truncated = len(lines) > max_lines
        if truncated:
            lines = lines[:max_lines]
        result = {
            'address': f'0x{ea:x}',
            'name': name,
            'size_bytes': size_bytes,
            'pseudocode': '\n'.join(lines),
            'line_count': len(lines),
            'truncated': truncated,
            'status': 'ready',
            'generation': current_gen,
        }
        _atomic_write(cache_file, json.dumps(result, indent=2))
        if name:
            name_file = decompile_dir / f'{name}.json'
            if not name_file.exists():
                _atomic_write(name_file, json.dumps(result, indent=2))
    except Exception as exc:
        # Cache the failure so we don't retry forever
        fail_result = {
            'address': f'0x{ea:x}',
            'pseudocode': None,
            'error': str(exc),
            'status': 'ready',
            'generation': current_gen,
        }
        _atomic_write(cache_file, json.dumps(fail_result, indent=2))
        print(f'[binary_worker] decompile failed at 0x{ea:x}: {exc}', file=sys.stderr, flush=True)


def _handle_search_pattern(req, sha_dir, patterns_dir, current_gen):
    """Run pattern search using session manager engine."""
    pattern_type = req.get("pattern_type", "")
    cache_file = patterns_dir / f"{pattern_type}_v1.json"
    if cache_file.exists():
        return

    mgr = _build_session_stub(sha_dir)
    try:
        result = mgr.search_pattern(mgr._active_binary_id, pattern_type, limit=50)
        result["generation"] = current_gen
        _atomic_write(cache_file, json.dumps(result, separators=(',', ':')))
    except (RuntimeError, OSError, ValueError, TypeError, KeyError, MemoryError) as exc:
        # Persist error so server can report it instead of silent failure
        _write_error(sha_dir, f"search_pattern_{pattern_type}", str(exc),
                     __import__('traceback').format_exc())
        # Write a partial result so the server doesn't keep re-queuing
        error_result = {
            "binary_id": req.get("binary_id", ""),
            "pattern_type": pattern_type,
            "count": 0,
            "matches": [],
            "error": str(exc),
            "generation": current_gen,
        }
        _atomic_write(cache_file, json.dumps(error_result, separators=(',', ':')))


def _handle_tool(req, sha_dir, results_dir, current_gen):
    """Run any worker tool via dispatch and cache the result.

    Translates queue request format to dispatch params format:
    - queue uses 'target' for address_or_name
    - dispatch expects 'binary_id' and 'address_or_name'
    """
    req_type = req.get("type", "")
    sha = sha_dir.name
    binary_id = f"b_{sha[:12]}"

    # Build dispatch params from queue request
    params = dict(req)
    params["binary_id"] = binary_id
    # Normalize field names: queue uses 'target', dispatch uses 'address_or_name'
    if "target" in params and "address_or_name" not in params:
        params["address_or_name"] = params.pop("target")

    # Cache key: prefer explicit _cache_key from server, fallback to address_or_name
    key = params.pop("_cache_key", "") or params.get("address_or_name", "")
    safe_key = key.replace("/", "_").replace("\\", "_").replace(":", "_")
    filename = f"{req_type}_{safe_key}.json" if safe_key else f"{req_type}.json"
    cache_file = results_dir / filename
    if cache_file.exists():
        return

    mgr = _build_session_stub(sha_dir)
    try:
        from reverser_belt_mcp.worker import _dispatch
        result = _dispatch(mgr, req_type, params)
        if isinstance(result, dict):
            result["generation"] = current_gen
            _atomic_write(cache_file, json.dumps(result, separators=(',', ':')))
    except (RuntimeError, OSError, ValueError, TypeError, KeyError,
            AttributeError, IndexError, MemoryError) as exc:
        import sys
        print(f'[binary_worker] _handle_tool error: {req_type}: {exc}', file=sys.stderr, flush=True)
        # Write error to the STANDARD cache file so the server finds it
        # and stops re-queuing. Previously wrote to _error.json which the
        # server's get_result never checked -- causing infinite re-queue loops.
        _atomic_write(cache_file, json.dumps({
            'status': 'error',
            'error': str(exc),
            'type': req_type,
            'binary_id': params.get('binary_id', ''),
        }))


def _handle_mutation(req, sha_dir, gen, write_results_dir, decompile_dir):
    """Apply a write mutation (unsupported with Kuna backend)."""
    ticket_id = req.get("ticket_id", "")
    mutation_type = req.get("type", "")
    result = {
        "ticket_id": ticket_id,
        "type": mutation_type,
        "status": "error",
        "error": "Mutations are not supported on the Kuna decompiler backend."
    }
    if ticket_id:
        result_file = write_results_dir / f"{ticket_id}.json"
        _atomic_write(result_file, json.dumps(result, indent=2))


def _build_session_stub(sha_dir: Path):
    """Build a minimal BinarySessionManager over the already-open database.

    The stub provides enough state for @requires decorators and all
    session methods to work. The binary is already loaded in this process,
    so the lifecycle stub always reports INDEXED state.
    """
    from reverser_belt_mcp.config import load_settings
    from reverser_belt_mcp.function_index import FunctionIndex
    from reverser_belt_mcp.lifecycle import BinaryLifecycle, BinaryState
    from reverser_belt_mcp.session import BinaryRecord, BinarySessionManager

    settings = load_settings()
    sha = sha_dir.name
    binary_id = f"b_{sha[:12]}"

    # Read root_filename from persisted state
    root_filename = ""
    state_file = sha_dir / "state.json"
    if state_file.exists():
        try:
            _state = json.loads(state_file.read_text(encoding="utf-8"))
            root_filename = _state.get("root_filename", "")
        except (ValueError, OSError):
            pass  # State file unreadable/malformed; proceed with empty root_filename

    binary_path = sha_dir / "workspace" / root_filename if root_filename else sha_dir / "workspace"
    if not binary_path.is_file():
        try:
            binary_path = _find_binary_path(sha_dir)
        except Exception:
            pass

    # Build section list from LIEF segments
    sections = []
    try:
        from reverser_belt_mcp.lief_backend import LiefBackend
        lief_backend = LiefBackend()
        lief_segs = lief_backend.get_segments(binary_path)
        for seg in lief_segs:
            va = seg.get("virtual_address", 0)
            sz = seg.get("virtual_size", 0)
            sections.append({
                "name": seg.get("name") or "",
                "start": f"0x{va:x}",
                "end": f"0x{va + sz:x}",
                "size": sz,
                "perm": seg.get("permissions", 0),
            })
    except Exception as exc:
        print(f"[worker] get_segments failed: {exc}", file=sys.stderr, flush=True)

    # Build mitigations from PE headers if available
    mitigations = {}
    try:
        from reverser_belt_mcp.lief_backend import LiefBackend
        lief_backend = LiefBackend()
        mitigations = lief_backend.get_mitigations(binary_path)
        # Add has_entry by checking if entry points exist in lief
        import lief
        binary = lief.parse(str(binary_path))
        if binary is not None:
            mitigations["has_entry"] = bool(binary.entrypoint != 0)
    except Exception as exc:
        print(f"[worker] get_mitigations failed: {exc}", file=sys.stderr, flush=True)

    mgr = BinarySessionManager.__new__(BinarySessionManager)
    mgr.settings = settings
    mgr._records = {}
    mgr._active_binary_id = binary_id
    mgr._indices = {}
    mgr._manifest_path = settings.cache_dir / "manifest.json"

    rec = BinaryRecord(
        binary_id=binary_id, path=binary_path,
        sha256=sha, size_bytes=binary_path.stat().st_size if binary_path.is_file() else 0,
        format="", arch="", bits=64,
        entry_points=[], function_count=len(_load_index_data(sha_dir)),
        segment_count=len(sections), imports_count=0, exports_count=0,
        strings_count=0, mitigations=mitigations, sections=sections,
        active=True, root_filename=root_filename, analysis_ready=True,
    )
    mgr._records[binary_id] = rec

    # Stub lifecycle: binary is always INDEXED in the worker
    class _StubLifecycle:
        """Minimal lifecycle that @requires decorator can call."""
        def __init__(self, bid, s):
            self._lc = BinaryLifecycle(
                binary_id=bid, sha256=s, original_path="",
                root_filename="", size_bytes=0,
            )
            self._lc.state = BinaryState.INDEXED

        def get(self, bid):
            """Return the wrapped lifecycle instance."""
            return self._lc

        def _reconcile(self, lc):
            pass  # No-op: binary is already loaded

    mgr._lifecycle = _StubLifecycle(binary_id, sha)

    index_path = sha_dir / "index.json"
    if index_path.exists():
        mgr._indices[binary_id] = FunctionIndex.load(index_path)
    else:
        from reverser_belt_mcp.function_index import build_function_index_from_kuna
        from reverser_belt_mcp.kuna_backend import KunaCLI
        from reverser_belt_mcp.lief_backend import LiefBackend
        try:
            kuna_cli = KunaCLI()
            lief_backend = LiefBackend()
            idx = build_function_index_from_kuna(binary_path, kuna_cli, lief_backend)
            idx.save(index_path)
            mgr._indices[binary_id] = idx
        except Exception as exc:
            # Let's create an empty FunctionIndex to avoid crashing
            print(f"[worker] stub failed to build function index: {exc}", file=sys.stderr, flush=True)
            idx = FunctionIndex(entries=[])
            mgr._indices[binary_id] = idx

    return mgr


def _load_index_data(sha_dir: Path) -> list:
    """Load the cached function index as a list of dicts."""
    index_path = sha_dir / "index.json"
    if not index_path.exists():
        return []
    try:
        return json.loads(index_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []


def _find_binary_path(sha_dir: Path) -> Path:
    workspace = sha_dir / "workspace"
    # Any non-artifact file, not just *.exe -- see run_worker's note. Keeps
    # .dll/.sys targets working on Windows for post-index request handling.
    candidates = [f for f in workspace.iterdir() if f.is_file()]
    # Exclude analysis artifact files
    candidates = [f for f in candidates if f.suffix.lower() not in
                  (".i64", ".idb", ".asm", ".id0", ".id1", ".id2", ".nam", ".til",
                   ".json", ".jsonl", ".log", ".processing")]
    if not candidates:
        raise FileNotFoundError("No binary found in workspace")
    return candidates[0]


def _resolve(address_or_name: str, sha_dir: Path) -> int | None:
    """Resolve an address or symbol name to an effective address, or None."""
    target = address_or_name.strip()
    if target.startswith(("0x", "0X")):
        return int(target, 16)
    try:
        return int(target)
    except ValueError:
        index_data = _load_index_data(sha_dir)
        target_lower = target.lower()
        for item in index_data:
            if item.get("name", "").lower() == target_lower:
                addr_str = item.get("address", "")
                if addr_str.startswith("0x"):
                    return int(addr_str, 16)
        return None


def _update_state(sha_dir: Path, **updates: Any) -> None:
    """Update the lifecycle state.json."""
    state_path = sha_dir / "state.json"
    state: dict[str, Any] = {}
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass  # State file unreadable/corrupt; updates will overwrite with fresh state
    state.update(updates)
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def main() -> int:
    """Entry point for worker subprocess."""
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--cache-dir", required=True)
    parser.add_argument("--idle-timeout", type=int, default=900)
    args = parser.parse_args()

    # Redirect stderr to log file FIRST -- before anything can crash
    log_dir = Path(args.cache_dir) / args.sha256 / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "worker_stderr.log"
    try:
        sys.stderr = open(log_file, "a", encoding="utf-8", buffering=1)  # line-buffered
    except OSError:
        pass  # Log file unavailable; keep original stderr so worker can still report errors

    print(f"[worker] PID={__import__('os').getpid()} sha={args.sha256[:12]} starting", file=sys.stderr, flush=True)

    try:
        run_worker(args.sha256, Path(args.cache_dir), args.idle_timeout)
    except (RuntimeError, OSError, MemoryError, SystemError, ValueError, KeyError):
        import traceback
        traceback.print_exc(file=sys.stderr)
        sys.stderr.flush()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
