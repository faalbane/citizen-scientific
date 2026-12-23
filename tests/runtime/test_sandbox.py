from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from csci.runtime import sandbox, selftest
from csci.runtime.errors import HostError
from csci.runtime.frames import FrameError, read_frame, write_frame
from tests.conftest import HELLO, SPIN, make_unit, run_wasm, wat


def test_sandbox_agrees_with_direct_execution() -> None:
    unit, wasm, files = selftest.probe()
    result = sandbox.run(unit, wasm, files, wall_seconds=60)
    assert result.execution.outcome.digest == selftest.GOLDEN_PROBE_OUTCOME
    assert result.execution.outputs["out/probe.txt"].startswith(b"arguments=")
    if sys.platform == "linux":
        assert "seccomp" in result.lockdown


def test_wall_clock_limit_is_a_host_error() -> None:
    started = time.monotonic()
    with pytest.raises(HostError) as caught:
        sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=1)
    assert caught.value.code == "timeout"
    assert time.monotonic() - started < 10


def test_cancellation() -> None:
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    with pytest.raises(HostError) as caught:
        sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=60, cancel=cancel)
    assert caught.value.code == "cancelled"


def test_child_gets_no_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "hunter2")
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "AMD64")  # without it, Windows does not always know what it runs on
    environment = sandbox._environment()
    assert "AWS_SECRET_ACCESS_KEY" not in environment
    assert environment["PROCESSOR_ARCHITECTURE"] == "AMD64"


def test_large_inputs_and_outputs_do_not_deadlock() -> None:
    data = os.urandom(8 * 2**20)
    echo = wat("""
    (module
      (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 200)
      (data (i32.const 1024) "\\00\\00\\01\\00\\00\\00\\80\\00")
      (data (i32.const 1088) "in/data")
      (func (export "_start")
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 1088) (i32.const 7) (i32.const 0)
          (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 1056)))
        (drop (call $read (i32.load (i32.const 1056)) (i32.const 1024) (i32.const 1) (i32.const 1060)))
        (drop (call $write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1064)))))
    """)
    files = {"in/data": data}
    result = sandbox.run(make_unit(echo, files=files), echo, files, wall_seconds=60)
    assert result.execution.outputs == {"stdout": data, "stderr": b""}
    assert result.execution == run_wasm(echo, files=files)


@pytest.mark.skipif(sys.platform != "linux", reason="OS lockdown is Linux only in v0.1")
def test_lockdown_stops_native_code() -> None:
    """Assume WebAssembly has already been escaped and native code runs in the sandbox process."""
    attack = """
import ctypes, os, socket, sys
from csci.runtime import lockdown
libc = ctypes.CDLL(None, use_errno=True)
r, w = os.pipe()
active = lockdown.apply()
results = {}
def attempt(name, action):
    try:
        action()
        results[name] = "ALLOWED"
    except OSError as error:
        results[name] = "denied"
def raw(number, *arguments):
    if libc.syscall(number, *arguments) == -1:
        raise OSError(ctypes.get_errno(), "")
attempt("read a file", lambda: open("/etc/passwd").close())
attempt("write a file", lambda: open("/tmp/csci-escape", "w").close())
attempt("list a directory", lambda: os.listdir("/"))
attempt("stat a file", lambda: os.stat("/etc/passwd"))
attempt("delete a file", lambda: os.unlink("/tmp/x"))
attempt("open a socket", lambda: socket.socket())
attempt("open a unix socket", lambda: socket.socket(socket.AF_UNIX))
attempt("fork", lambda: os.fork())
attempt("execute a program", lambda: os.execv("/bin/true", ["true"]))
attempt("signal the harness", lambda: os.kill(os.getppid(), 0))
attempt("signal itself through tgkill", lambda: raw(234 if os.uname().machine == "x86_64" else 131, os.getpid(), 1, 0))
attempt("trace a process", lambda: raw(101 if os.uname().machine == "x86_64" else 117, 0, 0, 0, 0))
attempt("io_uring", lambda: raw(425, 1, ctypes.create_string_buffer(256)))
attempt("bpf", lambda: raw(321 if os.uname().machine == "x86_64" else 280, 0, ctypes.create_string_buffer(256), 128))
attempt("new user namespace", lambda: raw(272 if os.uname().machine == "x86_64" else 97, 0x10000000))
attempt("CONTROL write to a pipe it already has", lambda: os.write(w, b"x"))
import threading
def start_thread():
    thread = threading.Thread(target=lambda: None); thread.start(); thread.join()
attempt("CONTROL start a thread", start_thread)
print(sorted(active)); print("\\n".join(f"{name}: {verdict}" for name, verdict in results.items()), flush=True)
os._exit(0)
"""
    completed = subprocess.run([sys.executable, "-c", attack], capture_output=True, text=True, check=False, timeout=60)
    lines = completed.stdout.splitlines()
    assert lines, completed.stderr
    assert "seccomp" in lines[0]
    verdicts = dict(line.rsplit(": ", 1) for line in lines[1:])
    controls = {name for name in verdicts if name.startswith("CONTROL")}
    assert len(verdicts) == 17
    assert {name for name, verdict in verdicts.items() if verdict == "ALLOWED"} == controls


@pytest.mark.skipif(sys.platform != "linux", reason="uses /proc")
def test_no_orphans_when_the_harness_dies() -> None:
    script = """
import glob, os, sys, threading, time
sys.path.insert(0, sys.argv[1])
from csci.runtime import sandbox
from tests.conftest import HELLO, SPIN, make_unit
unit = make_unit(SPIN, fuel=10**15)
threading.Thread(target=lambda: sandbox.run(unit, SPIN, {}, wall_seconds=60), daemon=True).start()
time.sleep(1.5)
print(*(open(path).read() for path in glob.glob("/proc/self/task/*/children")), flush=True)
os.kill(os.getpid(), 9)
"""
    root = str(Path(__file__).parents[2])
    completed = subprocess.run(
        [sys.executable, "-c", script, root], capture_output=True, text=True, check=False, timeout=60
    )
    children = completed.stdout.split()
    assert children, completed.stderr
    deadline = time.monotonic() + 5
    while any(Path(f"/proc/{pid}/cmdline").exists() and Path(f"/proc/{pid}/cmdline").read_bytes() for pid in children):
        assert time.monotonic() < deadline, "the sandbox process outlived its harness"
        time.sleep(0.05)


def test_large_kernels_are_compiled_once(tmp_path: Path) -> None:
    padding = b"\0" + _leb(2**20 + 7) + b"\x06filler" + bytes(2**20)  # a custom section, ignored by the engine
    kernel = HELLO + padding
    cache = sandbox.CompileCache(tmp_path)
    unit = make_unit(kernel)
    first = sandbox.run(unit, kernel, {}, wall_seconds=60, cache=cache)
    (entry,) = tmp_path.glob("*.cwasm")
    written = entry.read_bytes()
    second = sandbox.run(unit, kernel, {}, wall_seconds=60, cache=cache)
    assert first.execution == second.execution == run_wasm(kernel)
    assert entry.read_bytes() == written
    entry.write_bytes(b"corrupt")
    assert sandbox.run(unit, kernel, {}, wall_seconds=60, cache=cache).execution == first.execution
    assert entry.stat().st_size == len(written), "an unusable entry is replaced"


def _leb(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes([*out, value])


def test_hints_for_authors() -> None:
    result = sandbox.run(make_unit(HELLO, files={"in/unused": b""}), HELLO, {"in/unused": b""}, wall_seconds=60)
    hints = result.execution.diagnostics
    assert (hints.peak_memory_bytes, hints.missing_files, hints.unused_inputs) == (65536, (), ("in/unused",))


@pytest.mark.skipif(sys.platform != "linux", reason="OS lockdown is Linux only in v0.1")
@pytest.mark.parametrize(("lives", "result"), [(0.3, "locked down"), (60, "already has 2 threads")])
def test_lockdown_never_leaves_another_thread_outside(lives: float, result: str) -> None:
    """A thread started earlier would keep its privileges while sharing memory with the hostile one.

    One that is just ending is waited for. Even after it was joined, it can stay on the kernel's list for a moment.
    """
    script = f"""
import threading, time
from csci.runtime import lockdown
threading.Thread(target=time.sleep, args=({lives},), daemon=True).start()
lockdown._PATIENCE_SECONDS = 2.0
try:
    lockdown.apply()
    print("locked down")
except RuntimeError as error:
    print(error)
"""
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=60)
    assert result in completed.stdout, completed.stderr


class TestFrames:
    def test_round_trip(self) -> None:
        stream = io.BytesIO()
        write_frame(stream, {"a": [1, "é"]}, [b"", b"xyz"])
        stream.seek(0)
        assert read_frame(stream) == ({"a": [1, "é"]}, [b"", b"xyz"])

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"XXXXX" + bytes(8),
            b"CSCI\x01",
            b"CSCI\x01" + b"\xff" * 8,  # 4 GiB header, 4 billion blobs
            b"CSCI\x01\x02\0\0\0\x01\0\0\0" + b"\xff" * 8 + b"{}",  # one blob of 2^64-1 bytes
            b"CSCI\x01\x02\0\0\0\0\0\0\0[]",
            b"CSCI\x01\x02\0\0\0\0\0\0\0{x",
            b"CSCI\x01\x05\0\0\0\0\0\0\0{}",
        ],
    )
    def test_hostile_replies_are_rejected_cheaply(self, data: bytes) -> None:
        with pytest.raises(FrameError):
            read_frame(io.BytesIO(data), max_blob_bytes=1000)
