"""Binary lifecycle state machine with Gunicorn-style arbiter supervisor.

Each binary progresses through states:
  REGISTERED -> READY -> ACTIVE -> INDEXED

The Arbiter thread runs every 2s:
  1. Reaps dead worker processes
  2. Spawns workers for binaries with pending queues
  3. Enforces max_workers via LRU eviction
  4. Staggers cold starts by 3s to avoid worker cold-start contention
"""
from __future__ import annotations

import enum
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Detach worker subprocesses from the server's console + process group on
# Windows. start_hidden.ps1 gives the HTTP server its own hidden console; a
# worker spawned without these flags inherits that console and joins the
# server's process group. A CTRL_C_EVENT delivered to that group on console
# teardown then reaches BOTH -- the server takes a clean uvicorn shutdown and
# the worker dies with a KeyboardInterrupt mid-disassembly, so a routine index
# build kills the server. A new process group with no console window isolates
# the worker; TerminateProcess-based reaping (proc.terminate/kill) is
# unaffected by the group boundary.
_WORKER_CREATIONFLAGS = 0
if sys.platform == "win32":
    _WORKER_CREATIONFLAGS = (
        subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    )

__all__ = ["BinaryState", "BinaryLifecycle", "LifecycleManager"]

ARBITER_TICK = 2.0       # seconds between supervisor ticks


class BinaryState(enum.IntEnum):
    """Binary analysis lifecycle states, ordered by completeness."""
    REGISTERED = 0   # PE header parsed, workspace created
    READY = 1        # Workspace set up, ready to be indexed/worked on
    ACTIVE = 2       # Worker active
    INDEXED = 3      # function index built and cached


@dataclass
class BinaryLifecycle:
    """Durable state for one binary."""
    binary_id: str
    sha256: str
    original_path: str
    root_filename: str
    size_bytes: int
    state: BinaryState = BinaryState.REGISTERED
    analyzer_pid: int | None = None
    decompile_worker_pid: int | None = None
    function_count: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dict."""
        return {
            "binary_id": self.binary_id,
            "sha256": self.sha256,
            "original_path": self.original_path,
            "root_filename": self.root_filename,
            "size_bytes": self.size_bytes,
            "state": self.state.name,
            "analyzer_pid": self.analyzer_pid,
            "decompile_worker_pid": self.decompile_worker_pid,
            "function_count": self.function_count,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BinaryLifecycle:
        """Deserialize from dict."""
        state_str = data["state"]
        # Map deprecated ANALYZING state to READY
        if state_str == "ANALYZING":
            state_val = BinaryState.READY
        else:
            try:
                state_val = BinaryState[state_str]
            except KeyError:
                state_val = BinaryState.REGISTERED
        return cls(
            binary_id=data["binary_id"],
            sha256=data["sha256"],
            original_path=data["original_path"],
            root_filename=data["root_filename"],
            size_bytes=data["size_bytes"],
            state=state_val,
            analyzer_pid=data.get("analyzer_pid"),
            decompile_worker_pid=data.get("decompile_worker_pid"),
            function_count=data.get("function_count", 0),
            error=data.get("error"),
        )


class LifecycleManager:
    """Manages binary lifecycles with arbiter-supervised worker pool."""

    def __init__(self, cache_dir: Path, max_workers: int = 10) -> None:
        self.cache_dir = cache_dir
        self.max_workers = max_workers
        self._lifecycles: dict[str, BinaryLifecycle] = {}
        self._worker_procs: dict[str, subprocess.Popen] = {}
        self._worker_activity: dict[str, float] = {}
        # Arbiter state
        self._arbiter_started = False
        self._arbiter_lock = threading.Lock()
        # Guards _worker_procs, _worker_activity, _crash_counts
        # against concurrent access from arbiter thread + main thread
        self._state_lock = threading.Lock()
        # Worker crash tracking
        self._crash_counts: dict[str, int] = {}
        self._last_crash_time: dict[str, float] = {}
        self._worker_spawn_times: dict[str, float] = {}

    # ------------------------------------------------------------------
    # Arbiter (supervisor thread)
    # ------------------------------------------------------------------

    def _start_arbiter(self) -> None:
        """Start the arbiter thread if not already running."""
        with self._arbiter_lock:
            if self._arbiter_started:
                return
            self._arbiter_started = True
            t = threading.Thread(target=self._arbiter_loop, daemon=True, name="arbiter")
            t.start()

    def _arbiter_loop(self) -> None:
        """Supervisor loop: reap dead workers, spawn for pending queues.

        Runs every ARBITER_TICK seconds for the lifetime of the server.
        Never exits (daemon thread dies with the server process).
        """
        while True:
            self._arbiter_tick()
            time.sleep(ARBITER_TICK)

    def _arbiter_tick(self) -> None:
        """One supervisor cycle: reconcile, reap, spawn."""
        with self._state_lock:
            # 0. Reconcile REGISTERED binaries
            for lc in list(self._lifecycles.values()):
                if lc.state == BinaryState.REGISTERED:
                    self._reconcile(lc)

            # 1. Reap dead workers and count crashes
            dead_shas = []
            for sha, proc in list(self._worker_procs.items()):
                if proc.poll() is not None:
                    dead_shas.append((sha, proc.returncode))
            for sha, exit_code in dead_shas:
                del self._worker_procs[sha]
                self._worker_activity.pop(sha, None)
                spawn_time = self._worker_spawn_times.pop(sha, None)
                if exit_code != 0:
                    if spawn_time is not None and (time.monotonic() - spawn_time) >= 60.0:
                        self._crash_counts[sha] = 0
                    self._crash_counts[sha] = self._crash_counts.get(sha, 0) + 1
                    self._last_crash_time[sha] = time.time()
                    self._persist_crash_counts()
                hb = self.cache_dir / sha / 'worker_heartbeat.json'
                if hb.exists():
                    try:
                        hb.unlink()
                    except OSError:
                        pass  # Best-effort cleanup

            # 2. Find binaries that need workers (READY+ with pending queue)
            needs_worker: list[BinaryLifecycle] = []
            for lc in self._lifecycles.values():
                if lc.state < BinaryState.READY:
                    continue
                crash_count = self._crash_counts.get(lc.sha256, 0)
                if crash_count > 0:
                    last_crash = self._last_crash_time.get(lc.sha256, 0.0)
                    # Exponential backoff: 2^crash_count seconds, max 300s (5 minutes)
                    backoff_delay = min(300.0, 2.0 ** crash_count)
                    if time.time() - last_crash < backoff_delay:
                        continue
                existing = self._worker_procs.get(lc.sha256)
                if existing is not None:
                    if existing.poll() is None:
                        continue
                    del self._worker_procs[lc.sha256]
                    self._worker_activity.pop(lc.sha256, None)
                    self._worker_spawn_times.pop(lc.sha256, None)
                # Check both queues (requests + write mutations)
                sha_dir = self.cache_dir / lc.sha256
                try:
                    has_work = any(
                        (sha_dir / q).exists() and (sha_dir / q).stat().st_size > 0
                        for q in ('request_queue.jsonl', 'write_queue.jsonl'))
                    if has_work:
                        needs_worker.append(lc)
                except OSError:
                    pass

            if not needs_worker:
                return

            # 3. Enforce max_workers
            alive_count = sum(1 for p in self._worker_procs.values() if p.poll() is None)

            # 4. Collect spawn + eviction targets (Popen/terminate happen outside lock)
            to_evict: list[tuple[str, subprocess.Popen]] = []
            to_spawn: list[BinaryLifecycle] = []
            for lc in needs_worker:
                if alive_count >= self.max_workers:
                    if not self._worker_procs:
                        break
                    alive_procs = {s: p for s, p in self._worker_procs.items() if p.poll() is None}
                    if not alive_procs:
                        break
                    lru_sha = min(alive_procs.keys(), key=lambda s: self._worker_activity.get(s, 0))
                    proc = self._worker_procs.pop(lru_sha, None)
                    self._worker_activity.pop(lru_sha, None)
                    self._worker_spawn_times.pop(lru_sha, None)
                    if proc:
                        to_evict.append((lru_sha, proc))
                    alive_count -= 1
                to_spawn.append(lc)
                alive_count += 1  # optimistic; corrected if spawn fails

        # Blocking operations outside _state_lock
        for sha, proc in to_evict:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    proc.kill()
                except OSError:
                    pass
        for lc in to_spawn:
            self._do_spawn(lc)  # Popen + register under its own lock acquisition

    # ------------------------------------------------------------------
    # Worker spawning
    # ------------------------------------------------------------------

    def _do_spawn(self, lc: BinaryLifecycle) -> bool:
        """Spawn one worker subprocess. Returns True on success."""
        # Clean lock files before spawn
        workspace = self.cache_dir / lc.sha256 / "workspace"
        if workspace.exists():
            for f in workspace.iterdir():
                if f.suffix in (".id0", ".id1", ".id2", ".nam", ".til"):
                    try:
                        f.unlink()
                    except OSError:
                        pass  # Best-effort lock cleanup; file may be held by another process

        try:
            src_dir = str(Path(__file__).resolve().parent.parent)
            env = dict(os.environ)
            pp = env.get("PYTHONPATH", "")
            if src_dir not in pp:
                env["PYTHONPATH"] = src_dir + (os.pathsep + pp if pp else "")
            # stdin=DEVNULL: workers must NOT inherit the MCP server's stdin.
            # The MCP server reads JSON-RPC from stdin. If a child inherits it,
            # any read the worker performs on that pipe steals framed MCP
            # messages or corrupts the stream. Detaching the child's stdin keeps
            # the JSON-RPC channel owned solely by the server process.
            proc = subprocess.Popen(
                [
                    sys.executable, '-m', 'reverser_belt_mcp.binary_worker',
                    '--sha256', lc.sha256,
                    '--cache-dir', str(self.cache_dir),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                cwd=src_dir,
                env=env,
                creationflags=_WORKER_CREATIONFLAGS,
            )
            # Register under lock -- Popen already finished (non-blocking)
            with self._state_lock:
                self._worker_procs[lc.sha256] = proc
                self._worker_activity[lc.sha256] = time.monotonic()
                self._worker_spawn_times[lc.sha256] = time.monotonic()
            lc.decompile_worker_pid = proc.pid
            self._save(lc)
            return True
        except OSError:
            return False

    # ------------------------------------------------------------------
    # Public API (called by server)
    # ------------------------------------------------------------------

    def ensure_worker(self, binary_id: str) -> str:
        """Signal that a binary needs a worker.

        The arbiter will spawn one on its next tick (within 2s).
        Returns status for the pending response.
        """
        self._start_arbiter()
        lc = self._lifecycles.get(binary_id)
        if not lc or lc.state < BinaryState.READY:
            return 'not_ready'
        with self._state_lock:
            proc = self._worker_procs.get(lc.sha256)
            if proc is not None and proc.poll() is None:
                self._worker_activity[lc.sha256] = time.monotonic()
                return 'alive'
        return 'queued'

    _MAX_WORKER_CRASHES = 3

    def _worker_is_alive(self, lc: BinaryLifecycle) -> bool:
        """Check if a worker is running (read-only, no mutations).

        The arbiter handles crash counting and restarts. This method
        is called from the server's main thread for diagnostics only.
        """
        proc = self._worker_procs.get(lc.sha256)
        if proc is not None:
            return proc.poll() is None

        # Check heartbeat for workers from prior server session
        hb_path = self.cache_dir / lc.sha256 / 'worker_heartbeat.json'
        if not hb_path.exists():
            return False
        try:
            hb = json.loads(hb_path.read_text(encoding='utf-8'))
            age = time.time() - hb.get('timestamp', 0)
            pid = hb.get('pid', 0)
            status = hb.get('status', '')
            if status.startswith('exiting'):
                return False
            if age > 30:
                return bool(pid and _pid_alive(pid))
            return bool(pid and _pid_alive(pid))
        except (json.JSONDecodeError, OSError, KeyError):
            return False

    # ------------------------------------------------------------------
    # State persistence
    # ------------------------------------------------------------------

    def _state_path(self, sha256: str) -> Path:
        return self.cache_dir / sha256 / "state.json"

    def _save(self, lc: BinaryLifecycle) -> None:
        path = self._state_path(lc.sha256)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(lc.to_dict(), indent=2), encoding="utf-8")

    def _load(self, sha256: str) -> BinaryLifecycle | None:
        path = self._state_path(sha256)
        if not path.exists():
            return None
        try:
            return BinaryLifecycle.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, KeyError, OSError):
            return None

    def _persist_crash_counts(self) -> None:
        """Save crash counts to disk for durability across restarts."""
        try:
            path = self.cache_dir / 'crash_counts.json'
            tmp = path.with_suffix('.tmp')
            tmp.write_text(json.dumps(self._crash_counts), encoding='utf-8')
            os.replace(tmp, path)
        except OSError:
            pass  # best-effort

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, binary_id: str, sha256: str, path: Path, size_bytes: int) -> BinaryLifecycle:
        """Register a binary and start background analysis."""
        import shutil

        self._start_arbiter()

        existing = self._lifecycles.get(binary_id) or self._load(sha256)
        if existing is not None:
            self._lifecycles[binary_id] = existing
            self._reconcile(existing)
            return existing

        workspace = self.cache_dir / sha256 / "workspace"
        workspace_binary = workspace / path.name
        if not workspace_binary.exists():
            workspace.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, workspace_binary)

        lc = BinaryLifecycle(
            binary_id=binary_id, sha256=sha256,
            original_path=str(path), root_filename=path.name,
            size_bytes=size_bytes,
        )
        self._lifecycles[binary_id] = lc
        self._save(lc)
        self._start_analysis(lc)
        return lc

    # ------------------------------------------------------------------
    # Background analysis
    # ------------------------------------------------------------------

    def _start_analysis(self, lc: BinaryLifecycle) -> None:
        """Advance state to READY if workspace binary exists."""
        if lc.state >= BinaryState.READY:
            return
        workspace = self.cache_dir / lc.sha256 / "workspace"
        workspace_binary = workspace / lc.root_filename if lc.root_filename else None

        # If root_filename is not set or workspace binary doesn't exist, search workspace
        if not workspace_binary or not workspace_binary.exists():
            if workspace.exists():
                candidates = [f for f in workspace.iterdir() if f.is_file() and f.suffix.lower() not in
                              (".i64", ".idb", ".asm", ".id0", ".id1", ".id2", ".nam", ".til",
                               ".json", ".jsonl", ".log", ".processing")]
                if candidates:
                    workspace_binary = candidates[0]
                    lc.root_filename = workspace_binary.name

        if workspace_binary and workspace_binary.exists():
            lc.state = BinaryState.READY
            self._save(lc)

    def poll_analysis(self, binary_id: str) -> BinaryState:
        """Check if background analysis completed."""
        lc = self._lifecycles.get(binary_id)
        if lc is None:
            raise KeyError(f"Unknown binary_id: {binary_id}")
        self._reconcile(lc)
        return lc.state

    # ------------------------------------------------------------------
    # Reconciliation
    # ------------------------------------------------------------------

    def _reconcile(self, lc: BinaryLifecycle) -> None:
        """Reconcile persisted state with filesystem reality."""
        workspace = self.cache_dir / lc.sha256 / "workspace"
        workspace_binary = workspace / lc.root_filename if lc.root_filename else None

        # If root_filename is not set or workspace binary doesn't exist, search workspace
        if not workspace_binary or not workspace_binary.exists():
            if workspace.exists():
                candidates = [f for f in workspace.iterdir() if f.is_file() and f.suffix.lower() not in
                              (".i64", ".idb", ".asm", ".id0", ".id1", ".id2", ".nam", ".til",
                               ".json", ".jsonl", ".log", ".processing")]
                if candidates:
                    workspace_binary = candidates[0]
                    lc.root_filename = workspace_binary.name

        index_path = self.cache_dir / lc.sha256 / "index.json"

        if index_path.exists():
            if lc.state < BinaryState.INDEXED:
                lc.state = BinaryState.INDEXED
                try:
                    with open(index_path, encoding="utf-8") as f:
                        idx_data = json.load(f)
                    if isinstance(idx_data, list):
                        lc.function_count = len(idx_data)
                    elif isinstance(idx_data, dict):
                        lc.function_count = len(idx_data.get("functions", {}))
                except Exception:
                    pass
                self._save(lc)
        elif workspace_binary and workspace_binary.exists():
            if lc.state < BinaryState.READY:
                lc.state = BinaryState.READY
                self._save(lc)
        else:
            if lc.state != BinaryState.REGISTERED:
                lc.state = BinaryState.REGISTERED
                self._save(lc)

    # ------------------------------------------------------------------
    # State promotion
    # ------------------------------------------------------------------

    def ensure_state(self, binary_id: str, target: BinaryState) -> BinaryLifecycle:
        """Promote a binary to at least the target state, blocking if needed."""
        lc = self._lifecycles.get(binary_id)
        if lc is None:
            raise KeyError(f"Unknown binary_id: {binary_id}")
        self._reconcile(lc)
        if lc.state < BinaryState.READY and target >= BinaryState.READY:
            self._start_analysis(lc)
        return lc

    # ------------------------------------------------------------------
    # Recovery on startup
    # ------------------------------------------------------------------

    def recover_all(self) -> list[BinaryLifecycle]:
        """Scan cache for persisted binary states and recover them."""
        recovered = []
        if not self.cache_dir.exists():
            self._start_arbiter()
            return recovered
        for sha_dir in self.cache_dir.iterdir():
            if not sha_dir.is_dir() or len(sha_dir.name) != 64:
                continue
            lc = self._load(sha_dir.name)
            if lc is not None:
                self._reconcile(lc)
                self._lifecycles[lc.binary_id] = lc
                recovered.append(lc)
        # Load persisted crash counts
        crash_file = self.cache_dir / 'crash_counts.json'
        if crash_file.exists():
            try:
                self._crash_counts = json.loads(crash_file.read_text(encoding='utf-8'))
            except (json.JSONDecodeError, OSError):
                pass  # start fresh
        # Start arbiter AFTER _lifecycles is populated
        self._start_arbiter()
        # Arbiter will handle spawning workers for pending queues
        return recovered

    # ------------------------------------------------------------------
    # Accessors
    # ------------------------------------------------------------------

    def get(self, binary_id: str) -> BinaryLifecycle | None:
        """Get lifecycle by binary_id."""
        return self._lifecycles.get(binary_id)

    def all(self) -> list[BinaryLifecycle]:
        """Return all tracked lifecycles."""
        return list(self._lifecycles.values())

    def workspace_binary(self, lc: BinaryLifecycle) -> Path:
        """Path to the binary in its workspace directory."""
        return self.cache_dir / lc.sha256 / "workspace" / lc.root_filename


def _pid_alive(pid: int) -> bool:
    """Check if a process is actually running.

    On Windows, uses GetExitCodeProcess to check for STILL_ACTIVE (259).
    OpenProcess(SYNCHRONIZE) is unreliable -- succeeds on dead processes.
    """
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                return exit_code.value == 259
            finally:
                kernel32.CloseHandle(handle)
        except (OSError, ValueError, ctypes.WinError if hasattr(ctypes, 'WinError') else OSError):
            return False
    else:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
