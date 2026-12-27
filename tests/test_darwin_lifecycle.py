"""Real-process tests for the macOS command lifecycle."""

import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from nono_py import AccessMode, CapabilitySet, sandboxed_exec

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS lifecycle contract")

# Starts one descendant, writes its PID, and then runs the given ending.
SPAWN = """
import os, sys, time
pid_file, ending = sys.argv[1], sys.argv[2]
if os.fork() == 0:
    os.setsid()
    if {double_fork} and os.fork():
        os._exit(0)
    # The sandbox does not permit writes to /dev/null.
    log = os.open(pid_file + ".log", os.O_RDWR | os.O_CREAT)
    for fd in (0, 1, 2):
        os.dup2(log, fd)
    with open(pid_file + ".tmp", "w") as f:
        f.write(str(os.getpid()))
    os.rename(pid_file + ".tmp", pid_file)
    time.sleep(60)
    os._exit(0)
deadline = time.monotonic() + 20
while not os.path.exists(pid_file):
    if time.monotonic() > deadline:
        sys.exit("the descendant did not start")
    time.sleep(0.01)
time.sleep(60 if ending == "wait" else 0)
"""


def caps_for(work: Path) -> CapabilitySet:
    caps = CapabilitySet()
    for path in {"/usr", "/bin", "/System", "/Library", "/dev", sys.prefix, sys.base_prefix}:
        caps.allow_path(path, AccessMode.READ)
    caps.allow_path(str(work), AccessMode.READ_WRITE)
    return caps


def spawn_command(pid_file: Path, ending: str, double_fork: bool = False) -> list[str]:
    script = SPAWN.format(double_fork=double_fork)
    return [sys.executable, "-I", "-c", script, str(pid_file), ending]


def alive(pid: int) -> bool:
    state = subprocess.run(  # noqa: S603
        ["/bin/ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, check=False
    ).stdout.strip()
    return bool(state) and not state.startswith("Z")


@pytest.fixture
def work(tmp_path: Path) -> Path:
    path = tmp_path.resolve() / "work"
    path.mkdir()
    return path


@pytest.fixture
def bystander():
    process = subprocess.Popen(["/bin/sleep", "60"])
    yield process
    still_running = process.poll() is None
    process.kill()
    process.wait()
    assert still_running, "cleanup signalled an unrelated process"


@pytest.mark.usefixtures("bystander")
@pytest.mark.parametrize("double_fork", [False, True])
def test_normal_exit_stops_a_descendant_in_another_session(work, double_fork):
    pid_file = work / "pid"
    result = sandboxed_exec(caps_for(work), spawn_command(pid_file, "exit", double_fork))
    assert result.exit_code == 0, result.stderr
    assert not alive(int(pid_file.read_text()))


@pytest.mark.usefixtures("bystander")
def test_timeout_stops_a_descendant_in_another_session(work):
    pid_file = work / "pid"
    result = sandboxed_exec(caps_for(work), spawn_command(pid_file, "wait"), timeout_secs=3)
    assert result.exit_code == 124
    assert not alive(int(pid_file.read_text()))


@pytest.mark.usefixtures("bystander")
def test_killed_caller_group_still_gets_a_clean_tree(work, tmp_path):
    pid_file = work / "pid"
    lifecycle = tmp_path.resolve() / "lifecycle"
    lifecycle.mkdir(mode=0o700)
    worker = textwrap.dedent(
        f"""
        import sys
        sys.path.insert(0, {str(Path(__file__).parent)!r})
        from pathlib import Path
        from nono_py import sandboxed_exec
        from test_darwin_lifecycle import caps_for, spawn_command
        sandboxed_exec(
            caps_for(Path({str(work)!r})),
            spawn_command(Path({str(pid_file)!r}), "wait"),
            lifecycle_dir={str(lifecycle)!r},
        )
        """
    )
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", worker], start_new_session=True
    )
    deadline = time.monotonic() + 20
    while not pid_file.exists():
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.02)
    os.killpg(process.pid, signal.SIGKILL)
    process.wait()

    while True:
        status = json.loads((lifecycle / "status.json").read_text())
        if status["state"] in {"succeeded", "failed"}:
            break
        assert time.monotonic() < deadline
        time.sleep(0.02)
    assert status["state"] == "succeeded", status
    assert not alive(int(pid_file.read_text()))


def test_command_reads_the_standard_input_of_the_caller(work):
    worker = textwrap.dedent(
        f"""
        import sys
        sys.path.insert(0, {str(Path(__file__).parent)!r})
        from pathlib import Path
        from nono_py import sandboxed_exec
        from test_darwin_lifecycle import caps_for
        result = sandboxed_exec(caps_for(Path({str(work)!r})), ["/bin/sh", "-c", "cat; exit 3"])
        sys.stdout.buffer.write(bytes(result.stdout))
        sys.exit(result.exit_code)
        """
    )
    # More than a pipe holds.
    data = b"0123456789" * 30_000
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", worker], input=data, capture_output=True, check=False, timeout=30
    )
    assert (result.returncode, result.stdout) == (3, data), result.stderr


def test_concurrent_calls_return_complete_output(work):
    def run(index: int) -> tuple[int, bytes]:
        result = sandboxed_exec(caps_for(work), ["/bin/sh", "-c", f"sleep 0.1; echo {index}"])
        return result.exit_code, bytes(result.stdout)

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(run, range(40)))
    assert results == [(0, f"{index}\n".encode()) for index in range(40)]


def test_lifecycle_dir_that_the_command_can_write_is_rejected(work):
    with pytest.raises(ValueError, match="lifecycle_dir"):
        sandboxed_exec(caps_for(work), ["/usr/bin/true"], lifecycle_dir=str(work))


def test_existing_status_prevents_the_command_from_starting(work, tmp_path):
    lifecycle = tmp_path.resolve() / "lifecycle"
    lifecycle.mkdir(mode=0o700)
    (lifecycle / "status.json").write_text("{}")
    marker = work / "marker"
    with pytest.raises(RuntimeError, match=r"status\.json"):
        sandboxed_exec(
            caps_for(work), ["/usr/bin/touch", str(marker)], lifecycle_dir=str(lifecycle)
        )
    assert not marker.exists()
