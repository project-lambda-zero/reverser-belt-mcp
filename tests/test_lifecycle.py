# ruff: noqa: E402, I001
from __future__ import annotations

import time
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reverser_belt_mcp.lifecycle import LifecycleManager, BinaryState


@pytest.fixture
def custom_tmp_dir():
    """Custom temp directory fixture to avoid Windows pytest temp permission issues."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@patch("subprocess.Popen")
def test_lifecycle_exponential_backoff(mock_popen, custom_tmp_dir):
    # Setup manager
    manager = LifecycleManager(cache_dir=custom_tmp_dir, ida_dir=Path("mock_ida"), max_workers=2)

    # Register a binary
    sha = "a" * 64
    binary_id = "test_bin"
    dummy_exe = custom_tmp_dir / "test_bin.exe"
    dummy_exe.touch()

    lc = manager.register(binary_id, sha, dummy_exe, 1024)
    assert lc.state == BinaryState.READY

    # Mock Popen return value
    mock_proc = MagicMock()
    mock_proc.pid = 12345
    mock_proc.poll.return_value = None  # alive
    mock_popen.return_value = mock_proc

    # Write a dummy request to trigger work
    sha_dir = custom_tmp_dir / sha
    sha_dir.mkdir(parents=True, exist_ok=True)
    request_queue = sha_dir / "request_queue.jsonl"
    request_queue.write_text("dummy_request\n", encoding="utf-8")

    # Run arbiter tick: should spawn worker
    manager._arbiter_tick()
    assert sha in manager._worker_procs
    assert manager._worker_procs[sha] == mock_proc
    assert manager._crash_counts.get(sha, 0) == 0

    # Simulate worker crash (exit code 1)
    mock_proc.poll.return_value = 1
    mock_proc.returncode = 1

    # Arbiter tick should reap it, increment crash, and set crash time
    manager._arbiter_tick()
    assert sha not in manager._worker_procs
    assert manager._crash_counts.get(sha, 0) == 1
    assert sha in manager._last_crash_time

    # Try running tick again: backoff is 2 seconds (2**1).
    # Since we didn't advance time, it should NOT spawn.
    mock_popen.reset_mock()
    manager._arbiter_tick()
    mock_popen.assert_not_called()

    # Now mock time to advance by 3 seconds
    now = time.time()
    with patch("time.time", return_value=now + 3.0):
        manager._arbiter_tick()
        # It should spawn a new worker
        mock_popen.assert_called_once()


@patch("subprocess.Popen")
def test_lifecycle_stable_run_resets_crash(mock_popen, custom_tmp_dir):
    manager = LifecycleManager(cache_dir=custom_tmp_dir, ida_dir=Path("mock_ida"), max_workers=2)

    sha = "b" * 64
    binary_id = "test_bin_2"
    dummy_exe = custom_tmp_dir / "test_bin_2.exe"
    dummy_exe.touch()

    manager.register(binary_id, sha, dummy_exe, 1024)

    # Mock Popen return value
    mock_proc = MagicMock()
    mock_proc.pid = 12346
    mock_proc.poll.return_value = None  # alive
    mock_popen.return_value = mock_proc

    # Write a dummy request to trigger work
    sha_dir = custom_tmp_dir / sha
    sha_dir.mkdir(parents=True, exist_ok=True)
    request_queue = sha_dir / "request_queue.jsonl"
    request_queue.write_text("dummy_request\n", encoding="utf-8")

    # Set crash count to 2, simulating prior crashes
    manager._crash_counts[sha] = 2
    # Ensure backoff is past
    manager._last_crash_time[sha] = time.time() - 100.0

    # Arbiter tick spawns worker
    manager._arbiter_tick()
    assert sha in manager._worker_procs

    # Simulate worker runs stably for 65 seconds (monotonic time)
    start_mono = manager._worker_spawn_times[sha]
    mock_proc.poll.return_value = 1
    mock_proc.returncode = 1

    with patch("time.monotonic", return_value=start_mono + 65.0):
        manager._arbiter_tick()
        # Should reset crash count to 0, then increment to 1 (since it just crashed again)
        assert manager._crash_counts.get(sha, 0) == 1
