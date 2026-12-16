import contextlib
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from inertia.cli.fork_timeout import ForkChildExitError, run_captured_subprocess_tree, run_with_timeout_in_fork


@pytest.mark.parametrize("exit_code", [0, 3, 17])
def test_fork_hard_exit_preserves_typed_returncode(exit_code):
    """No-result exits retain OS status, including zero without an IPC result."""
    with pytest.raises(ForkChildExitError) as captured:
        run_with_timeout_in_fork(lambda: os._exit(exit_code), timeout=5)
    assert captured.value.returncode == exit_code


def _process_is_running(pid: int) -> bool:
    stat_path = Path("/proc") / str(pid) / "stat"
    if stat_path.exists():
        try:
            fields = stat_path.read_text(encoding="utf-8").split()
        except (FileNotFoundError, ProcessLookupError):
            return False
        return len(fields) < 3 or fields[2] not in {"X", "Z"}
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.parametrize("error", [FileNotFoundError, ProcessLookupError])
def test_process_disappearing_during_stat_read_is_stopped(
    monkeypatch: pytest.MonkeyPatch, error: type[OSError],
) -> None:
    """A process disappearing after stat lookup is no longer running."""
    def vanished_stat(_path: Path, *, encoding: str) -> str:
        raise error("process disappeared during procfs read")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "exists", lambda _path: True)
        patch.setattr(Path, "read_text", vanished_stat)
        assert not _process_is_running(123)


def test_fork_timeout_reaps_descendants_left_by_nested_timeout(tmp_path: Path) -> None:
    if os.name != "posix":
        try:
            run_with_timeout_in_fork(lambda: None, timeout=1)
        except RuntimeError as exc:
            assert str(exc) == "fork unavailable"
            return
        raise AssertionError("non-POSIX fork timeout did not refuse execution")

    marker = tmp_path / "descendant.pid"
    script = r'''
import os
import sys
import time
from pathlib import Path
from inertia.cli.fork_timeout import run_with_timeout_in_fork

marker = Path(sys.argv[1])

def spawn_descendant_and_block():
    descendant_pid = os.fork()
    if descendant_pid == 0:
        marker.write_text(str(os.getpid()), encoding="ascii")
        time.sleep(60)
        os._exit(0)
    deadline = time.monotonic() + 2.0
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    if not marker.exists():
        raise RuntimeError("descendant did not publish its PID")
    time.sleep(60)

def run_nested_timeout():
    try:
        run_with_timeout_in_fork(spawn_descendant_and_block, timeout=1)
    except TimeoutError:
        return "nested-timeout"
    raise AssertionError("nested timeout did not fire")

print(run_with_timeout_in_fork(run_nested_timeout, timeout=4))
'''

    result = subprocess.run(
        [sys.executable, "-c", script, str(marker)],
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "nested-timeout"
    descendant_pid = int(marker.read_text(encoding="ascii"))
    deadline = time.monotonic() + 2.0
    while _process_is_running(descendant_pid) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not _process_is_running(descendant_pid)


def test_fork_timeout_bounds_partial_result_reads() -> None:
    if os.name != "posix":
        return

    script = r'''
import os
import time
import inertia.cli.fork_timeout as fork_timeout

def arm_partial_result_write():
    # This callback runs only after the child has been admitted. Its next
    # write is the production result header, even when the owner is compiled.
    real_write = os.write

    def write_partial_result(fd, data):
        assert len(data) == 8 and int.from_bytes(data, "little") > 0
        assert real_write(fd, data[:1]) == 1
        real_write(1, b"partial result header written\n")
        time.sleep(60)
        return 1

    os.write = write_partial_result

started = time.monotonic()
try:
    fork_timeout.run_with_timeout_in_fork(arm_partial_result_write, timeout=1)
except TimeoutError as exc:
    print(type(exc).__name__)
    print(str(exc))
    print(f"{time.monotonic() - started:.3f}")
'''

    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[:2] == ["partial result header written", "TimeoutError"]
    assert "Timed out after 1s" in lines[2]
    assert float(lines[3]) < 2.5


@pytest.mark.parametrize("startup_delay", [0.0, 1.25])
def test_captured_subprocess_timeout_reaps_pipe_holding_descendants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, startup_delay: float,
) -> None:
    """A ready pipe-holding process tree is reaped within the cleanup budget."""
    if os.name != "posix":
        return

    marker = tmp_path / "captured-descendant.pid"
    script = r'''
import subprocess
import sys
import time
from pathlib import Path

marker = Path(sys.argv[1])
time.sleep(float(sys.argv[2]))
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
marker.write_text(str(child.pid), encoding="ascii")
time.sleep(60)
'''
    original_communicate = subprocess.Popen.communicate
    ready_at: float | None = None
    leader: subprocess.Popen[str] | None = None

    def communicate_after_ready(
        process: subprocess.Popen[str], input: str | None = None,
        timeout: float | None = None,
    ) -> tuple[str, str]:
        """Separate bounded fixture startup from the one-second cleanup budget."""
        nonlocal ready_at, leader
        leader = process
        if ready_at is None:
            setup_deadline = time.monotonic() + 10.0
            while not marker.exists() and time.monotonic() < setup_deadline:
                assert process.poll() is None, "fixture exited before spawning descendant"
                time.sleep(0.01)
            assert marker.exists(), "fixture did not publish descendant within setup budget"
            ready_at = time.monotonic()
        return original_communicate(process, input=input, timeout=timeout)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate_after_ready)
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            run_captured_subprocess_tree(
                [sys.executable, "-c", script, str(marker), str(startup_delay)],
                env=os.environ,
                timeout=1,
            )
        assert ready_at is not None
        assert time.monotonic() - ready_at < 3.0
        descendant_pid = int(marker.read_text(encoding="ascii"))
        deadline = time.monotonic() + 2.0
        while _process_is_running(descendant_pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not _process_is_running(descendant_pid)
    finally:
        # This runs after the real cleanup assertions, including on a failed control.
        if leader is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(leader.pid, signal.SIGKILL)
            leader.wait(timeout=3)
