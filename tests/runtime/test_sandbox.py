from __future__ import annotations

import contextlib
import hashlib
import io
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

import pytest

from csci.canonical import digest_bytes
from csci.runtime import sandbox, selftest
from csci.runtime.engine import Execution
from csci.runtime.errors import HostError
from csci.runtime.frames import FrameError, read_frame, write_frame
from tests.conftest import HELLO, SPIN, make_unit, run_wasm, wat

T = TypeVar("T")


def test_sandbox_agrees_with_direct_execution() -> None:
    unit, wasm, files = selftest.probe()
    result = sandbox.run(unit, wasm, files, wall_seconds=60)
    assert result.execution.outcome.digest == selftest.GOLDEN_PROBE_OUTCOME
    assert result.execution.outputs["out/probe.txt"].startswith(b"arguments=")
    if sys.platform == "linux":
        assert "seccomp" in result.lockdown
    if sys.platform == "darwin":
        assert result.lockdown == ("seatbelt",)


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
@pytest.mark.parametrize("paused", [False, True])
def test_no_orphans_when_the_harness_dies(paused: bool) -> None:
    """Nor if somebody pressed Ctrl-Z before. A paused process cannot notice that it is alone, and would stay for ever."""
    script = """
import glob, os, signal, sys, threading, time
sys.path.insert(0, sys.argv[1])
from csci.runtime import sandbox
from tests.conftest import HELLO, SPIN, make_unit
unit = make_unit(SPIN, fuel=10**15)
threading.Thread(target=lambda: sandbox.run(unit, SPIN, {}, wall_seconds=60), daemon=True).start()
time.sleep(1.5)
print(*(open(path).read() for path in glob.glob("/proc/self/task/*/children")), flush=True)
if sys.argv[2] == "True":
    pause = sandbox.paused()
    pause.__enter__()
    time.sleep(0.3)
os.kill(os.getpid(), 9)
"""
    root = str(Path(__file__).parents[2])
    completed = subprocess.run(
        [sys.executable, "-c", script, root, str(paused)], capture_output=True, text=True, check=False, timeout=60
    )
    children = completed.stdout.split()
    assert children, completed.stderr
    deadline = time.monotonic() + 5

    def is_there(pid: str) -> bool:
        try:
            return bool(Path(f"/proc/{pid}/cmdline").read_bytes())  # empty if it only waits to be collected
        except (FileNotFoundError, ProcessLookupError):
            return False

    try:
        while any(map(is_there, children)):
            assert time.monotonic() < deadline, "the sandbox process outlived its harness"
            time.sleep(0.05)
    finally:
        for pid in children:
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid), signal.SIGKILL)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")
def test_a_pause_does_not_count_against_the_time_limit() -> None:
    """Ctrl-Z over night cost all running tasks, at the moment of `fg`."""
    failed: list[HostError] = []

    def compute() -> None:
        try:
            sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=2.5)
        except HostError as error:
            failed.append(error)

    started = time.monotonic()
    thread = threading.Thread(target=compute)
    thread.start()
    time.sleep(1)
    with sandbox.paused():
        time.sleep(3)
    time.sleep(0.5)
    assert not failed
    thread.join(20)
    assert [error.code for error in failed] == ["timeout"]
    assert failed[0].message in ("stopped after 2 s", "stopped after 3 s")
    assert time.monotonic() - started > 5.4


@pytest.mark.parametrize("call", ["fd_read", "fd_write"])
def test_large_files_are_read_and_written_in_one_go(call: str) -> None:
    """Most programs do that. With copies of the whole on the way, it took more memory than had been set aside."""
    size = 160 * 2**20
    path, flags, rights = ("in/data", 0, 2) if call == "fd_read" else ("out/dat", 1, 64)
    kernel = wat(f"""
    (module
      (import "wasi_snapshot_preview1" "path_open"
        (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "{call}" (func $transfer (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") {size // 65536 + 2})
      (data (i32.const 2000) "{path}")
      (func (export "_start")
        (i32.store (i32.const 4000) (i32.const 65536)) (i32.store (i32.const 4004) (i32.const {size}))
        (if (call $open (i32.const 3) (i32.const 0) (i32.const 2000) (i32.const 7) (i32.const {flags})
                        (i64.const {rights}) (i64.const 0) (i32.const 0) (i32.const 3000)) (then (call $exit (i32.const 1))))
        (if (call $transfer (i32.load (i32.const 3000)) (i32.const 4000) (i32.const 1) (i32.const 5000))
          (then (call $exit (i32.const 2))))
        (if (i32.ne (i32.load (i32.const 5000)) (i32.const {size})) (then (call $exit (i32.const 3))))))
    """)
    files = {"in/data": bytes(size + 1)} if call == "fd_read" else {}
    limits = {"memory_bytes": size + 2**20, "output_bytes": 2**20 if files else size}
    execution = sandbox.run(make_unit(kernel, files=files, **limits), kernel, files, wall_seconds=60).execution
    assert execution.outcome.exit_code == 0
    assert files or len(execution.outputs["out/dat"]) == size


def test_machine_code_is_part_of_what_was_set_aside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It can be many times as large as the kernel. Linux does not count it, and nobody the copy that the harness holds."""
    requests: list[dict[str, Any]] = []

    def ask(header: dict[str, Any], blobs: list[bytes], *_: Any) -> tuple[dict[str, Any], list[bytes]]:
        requests.append(header)
        return ({"lockdown": []}, [bytes(5000)]) if header["only_compile"] else answer()

    monkeypatch.setattr(sandbox, "_ask", ask)
    kernel = HELLO + bytes(2**16)
    unit = make_unit(kernel, output_bytes=1000)
    for _ in range(2):
        assert sandbox.run(unit, kernel, {}, wall_seconds=60, cache=sandbox.CompileCache(tmp_path)).execution == HONEST
    first, second, third = requests
    assert (first["only_compile"], second["only_compile"], third["only_compile"]) == (True, False, False)
    copies = 2 if sys.platform == "linux" else 1  # other systems count the one in the sandbox process
    assert second["memory_bytes"] == third["memory_bytes"] == first["memory_bytes"] - copies * 5000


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
    for unusable in (b"corrupt", hashlib.sha256(b"for another processor").digest() + b"for another processor"):
        entry.write_bytes(unusable)
        assert sandbox.run(unit, kernel, {}, wall_seconds=60, cache=cache).execution == first.execution
        assert entry.stat().st_size == len(written), "an unusable entry is replaced"
    another_limit = make_unit(kernel, memory_bytes=2**20)
    assert sandbox.run(another_limit, kernel, {}, wall_seconds=60, cache=cache).execution == first.execution
    assert list(tmp_path.glob("*.cwasm")) == [entry], "the code is the same whatever the limits"


def test_the_compilers_memory_does_not_count_against_the_kernels() -> None:
    """The compiler takes half a gigabyte for this one, as for every program in Go, and does not give it back.

    The kernel's own gigabyte is reserved before it starts. With whatever limit, the two never fitted next to each other.
    """
    steps = "".join(
        f"(block (br_if 0 (local.get {n % 200})) "
        f"(local.set {(n * 7 + 1) % 200} (i32.add (local.get {n * 3 % 200}) (i32.const {n}))))"
        for n in range(20_000)
    )
    kernel = wat(f"""
    (module
      (memory (export "memory") 17)
      (data (i32.const 1024) "{"x" * 2**20}")
      (func (export "_start") (local {"i32 " * 200}) {steps}))
    """)
    outcome = sandbox.run(make_unit(kernel, memory_bytes=2**30), kernel, {}, wall_seconds=100).execution.outcome
    assert (outcome.status, outcome.reason) == ("ok", "exit")


def test_one_wrong_bit_in_the_compile_cache_changes_nothing(tmp_path: Path) -> None:
    """The engine believes what it is given. On a hub, this once made the referee overrule two honest volunteers."""
    marked = wat("""
    (module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 1024) "\\10\\04\\00\\00\\04\\00\\00\\00")
      (data (i32.const 1040) "1234")
      (func (export "_start")
        (drop (call $write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1032)))))
    """)
    kernel = marked + b"\0" + _leb(2**20 + 7) + b"\x06filler" + bytes(2**20)
    cache, unit = sandbox.CompileCache(tmp_path), make_unit(kernel)
    assert sandbox.run(unit, kernel, {}, wall_seconds=60, cache=cache).execution.outputs["stdout"] == b"1234"
    (entry,) = tmp_path.glob("*.cwasm")
    right = entry.read_bytes()
    wrong = bytearray(right)
    wrong[right.index(b"1234")] ^= 1
    entry.write_bytes(wrong)
    assert sandbox.run(unit, kernel, {}, wall_seconds=60, cache=cache).execution.outputs["stdout"] == b"1234"
    assert entry.read_bytes() == right


def test_the_compile_cache_tidies_up_when_it_is_opened(tmp_path: Path) -> None:
    """Somebody lowered the limit, or a harness was killed while it was writing."""
    cache = sandbox.CompileCache(tmp_path)
    for number, name in enumerate(("oldest", "older", "newest")):
        cache.put(name, name.encode() * 100)
        os.utime(cache._path(name), (number, number))
    for age, name in ((0, "now.partial"), (90_000, "long ago.partial")):
        (tmp_path / name).write_bytes(b"x")
        os.utime(tmp_path / name, (time.time() - age, time.time() - age))
    cache = sandbox.CompileCache(tmp_path, max_bytes=1200)
    assert [cache.get(name) for name in ("oldest", "older", "newest")] == [b"", b"older" * 100, b"newest" * 100]
    cache.put("larger than everything it may hold", bytes(1200))
    assert [bool(cache.get(name)) for name in ("older", "newest")] == [True, True]
    assert len(list(tmp_path.glob("*.cwasm"))) == 2
    assert [path.name for path in tmp_path.glob("*.partial")] == ["now.partial"], (
        "another harness may still be writing it"
    )


def _leb(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes([*out, value])


def test_a_kernel_may_start_with_all_the_memory_it_may_have() -> None:
    """Such as a large static array in C. This once took twice the memory and did not fit into the sandbox."""
    kernel = wat('(module (memory (export "memory") 4800) (func (export "_start")))')
    result = sandbox.run(make_unit(kernel, memory_bytes=300 * 2**20), kernel, {}, wall_seconds=60)
    assert result.execution.outcome.status == "ok"
    assert result.execution.diagnostics.peak_memory_bytes == 300 * 2**20


def test_a_file_with_many_names_is_there_only_once() -> None:
    """Eight hundred names for one megabyte took 860 MB on both sides of the pipe."""
    data = os.urandom(2**20)
    files = {f"in/{number}": data for number in range(800)}
    unit = make_unit(HELLO, files=files, memory_bytes=65536, output_bytes=1024)
    assert sandbox.memory_needed(unit.limits, len(HELLO), len(data)) < 200 * 2**20
    assert sandbox.run(unit, HELLO, files, wall_seconds=60).execution.outputs["stdout"] == b"ok"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not enforce it")
def test_compiling_a_kernel_cannot_take_more_memory_than_was_set_aside() -> None:
    """A small kernel that is made to be expensive once took 1.3 GiB of a volunteer who allowed 512 MiB."""
    script = """
import resource, sys
from csci.runtime import sandbox
from csci.runtime.errors import HostError
from tests.conftest import make_unit
from tests.runtime.test_sandbox import expensive_kernel
kernel = expensive_kernel()
unit = make_unit(kernel, memory_bytes=65536, output_bytes=1024)
try:
    sandbox.run(unit, kernel, {}, wall_seconds=100)
    print("compiled")
except HostError as error:
    print(error.message)
most = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
# On macOS, it is the harness that stops the compiler, a moment after it has gone too far.
most -= 2**30 if sys.platform == "darwin" else 0
print(most < sandbox.memory_needed(unit.limits, len(kernel)))
"""
    root = Path(__file__).parents[2]
    completed = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=110, cwd=root
    )
    explanation, within_limits = (
        completed.stdout.splitlines()
    )  # one line: the rest of what a compiler says helps nobody
    assert explanation.startswith("compiling the kernel takes more than the "), completed.stderr
    assert explanation.endswith("A higher memory limit for the task helps")
    assert within_limits == "True"


def expensive_kernel(loops: int = 100_000) -> bytes:
    """One function with many variables that are all needed in all of its loops."""
    code = bytearray(b"\x01" + _leb(200) + b"\x7e")
    for k in range(loops):
        a, b, c = k % 200, (k * 7 + 1) % 200, (k * 13 + 5) % 200
        code += b"\x03\x40"  # loop
        for j in range(3):
            code += b"\x20" + _leb((a + j) % 200) + b"\x20" + _leb((b + j) % 200) + b"\x7e\x21" + _leb((c + j) % 200)
        code += b"\x20" + _leb(c) + b"\xa7\x0d\x00\x0b"  # br_if 0, end
    code += b"\x0b"

    def section(number: int, content: bytes) -> bytes:
        return bytes([number]) + _leb(len(content)) + content

    return b"".join(
        [
            *(
                b"\0asm\x01\0\0\0",
                section(1, b"\x01\x60\x00\x00"),
                section(3, b"\x02\x00\x00"),
                section(5, b"\x01\x00\x01"),
            ),
            section(7, b"\x02\x06memory\x02\x00\x06_start\x00\x01"),
            section(10, b"\x02" + _leb(len(code)) + bytes(code) + b"\x02\x00\x0b"),
        ]
    )


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_a_sandbox_that_the_system_kills(monkeypatch: pytest.MonkeyPatch) -> None:
    """That is what a small server does when the memory is used up, and nobody could guess it from an exit status."""
    script = "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"
    monkeypatch.setattr(sandbox, "_command", lambda: [sys.executable, "-c", script])
    with pytest.raises(HostError) as caught:
        sandbox.run(make_unit(HELLO), HELLO, {}, wall_seconds=60)
    assert caught.value.code == "crashed"
    assert "probably because this computer ran out of memory" in caught.value.message


def _groups_share_the_processor() -> bool:
    try:
        return (
            sys.platform == "linux"
            and Path("/proc/sys/kernel/sched_autogroup_enabled").read_text(encoding="ascii").strip() == "1"
        )
    except OSError:
        return False


def _seen_at_work(monkeypatch: pytest.MonkeyPatch, look: Callable[[int], T]) -> T:
    """What ``look`` finds out about the process that runs a long task."""
    found: list[T] = []

    class Spy(subprocess.Popen):  # type: ignore[type-arg]
        def kill(self) -> None:
            if self.poll() is None:
                found.append(look(self.pid))
            super().kill()

    monkeypatch.setattr(subprocess, "Popen", Spy)
    with pytest.raises(HostError):
        sandbox.run(make_unit(SPIN, fuel=10**15), SPIN, {}, wall_seconds=2)
    return found[0]


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux has this priority")
def test_a_task_only_gets_the_time_that_nobody_else_wants(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _seen_at_work(monkeypatch, os.sched_getscheduler) == os.SCHED_IDLE


@pytest.mark.skipif(
    not _groups_share_the_processor(), reason="needs a Linux that divides the processor between sessions"
)
def test_other_programs_go_first_even_those_of_other_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sandbox process has the lowest priority there is. It still got half of a core that another program wanted."""
    group = _seen_at_work(monkeypatch, lambda pid: Path(f"/proc/{pid}/autogroup").read_text(encoding="ascii"))
    assert group.endswith(" nice 19\n")


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux has these mechanisms")
@pytest.mark.parametrize("missing", [("landlock",), ("seccomp",), ("landlock", "seccomp")], ids=" and ".join)
def test_a_linux_without_some_of_the_mechanisms(missing: tuple[str, ...]) -> None:
    """There csci can only be used with --wasm-only, but it must be possible to find that out."""
    script = f"""
import ctypes, platform, struct
column = {{"x86_64": 0, "aarch64": 1}}[platform.machine()]
numbers = {{"landlock": (444, 444), "seccomp": (317, 277)}}
def op(code, k, t=0, f=0): return struct.pack("<HBBI", code, t, f, k)
program = op(0x20, 0)
for name in {missing}:
    program += op(0x15, numbers[name][column], 0, 1) + op(0x06, 0x00050000 | 38)  # function not implemented
program += op(0x06, 0x7FFF0000)
libc, buffer = ctypes.CDLL(None), ctypes.create_string_buffer(program, len(program))
class Program(ctypes.Structure): _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
filter = Program(len(program) // 8, ctypes.addressof(buffer))
assert libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(22, 2, ctypes.byref(filter), 0, 0) == 0
from csci.runtime import lockdown
print(*lockdown.apply())
"""
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False, timeout=60)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.split() == [name for name in ("landlock", "seccomp") if name not in missing]


# --- whatever broke out of WebAssembly would be sitting at the other end of the pipe ----------------------

UNIT = make_unit(HELLO, output_bytes=1000)
HONEST = run_wasm(HELLO, output_bytes=1000)


def answer(**changes: Any) -> tuple[dict[str, Any], list[bytes]]:
    header = {
        "outcome": HONEST.outcome.to_wire(),
        "outputs": ["stderr", "stdout"],
        "lockdown": ["seccomp"],
        "peak_memory_bytes": 65536,
        "missing_files": [],
        "refused_files": [],
        "unused_inputs": [],
    }
    blobs = changes.pop("blobs", [HONEST.outputs["stderr"], HONEST.outputs["stdout"]])
    outcome = changes.pop("outcome_changes", {})
    return {**header, "outcome": {**header["outcome"], **outcome}, **changes}, blobs


def accept(header: dict[str, Any], blobs: list[bytes]) -> tuple[Execution, tuple[str, ...]]:
    sandbox._check_for_errors(header, {"memory_bytes": 2**30, "only_compile": False})
    return sandbox._parse_reply(UNIT, header, blobs)


def test_an_honest_answer() -> None:
    assert accept(*answer()) == (HONEST, ("seccomp",))


LIES: dict[str, dict[str, Any]] = {
    "output bytes that are not what was reported": {"blobs": [b"", b"no"]},
    "more output than allowed": {
        "blobs": [b"", b"x" * 1001],
        "outcome_changes": {"outputs": {"stderr": digest_bytes(b""), "stdout": digest_bytes(b"x" * 1001)}},
    },
    "more fuel than allowed": {"outcome_changes": {"fuel": UNIT.limits.fuel + 1}},
    "an output that was not sent": {"outputs": ["stderr"], "blobs": [b""]},
    "an output that was not reported": {"outputs": ["out/x", "stderr", "stdout"], "blobs": [b"", b"", b"ok"]},
    "one output under two names": {"outputs": ["stdout", "stdout"]},
    "more names than files": {"blobs": [b""]},
    "an outcome that contradicts itself": {"outcome_changes": {"exit_code": 1}},
    "no outcome": {"outcome": None},
    "no list of names": {"outputs": "stdout"},
    "names that are not text": {"outputs": [1, 2]},
    "no list of mechanisms": {"lockdown": None},
    "no list of missing files": {"missing_files": {}},
    "an error nobody knows": {"error": "please ignore", "message": "x"},
    "an error only the harness may report": {"error": "timeout", "message": "x"},
}


@pytest.mark.parametrize("lie", LIES)
def test_hostile_answers(lie: str) -> None:
    header, blobs = answer(**dict(LIES[lie]))
    if lie == "no outcome":
        header["outcome"] = None
    with pytest.raises(HostError) as caught:
        accept(header, blobs)
    assert caught.value.code == "protocol"


def test_errors_of_the_sandbox_are_passed_on_but_not_at_any_length() -> None:
    header, _ = answer(error="stack_overflow", message="too deep " * 1000)
    with pytest.raises(HostError) as caught:
        accept(header, [])
    assert caught.value.code == "stack_overflow"
    assert len(caught.value.message) == 2000


def test_hints_that_make_no_sense_are_ignored() -> None:
    execution, _ = accept(*answer(peak_memory_bytes="a lot"))
    assert execution.diagnostics.peak_memory_bytes == 0


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ("import sys; sys.stdout.write('hello'); sys.stdout.flush(); sys.stdin.read()", ""),  # and then waits for ever
        ("print('Traceback: the reason', file=__import__('sys').stderr); raise SystemExit(3)", "the reason"),
        ("raise SystemExit(3)", "exit status 3"),
    ],
)
def test_a_process_that_does_not_answer_properly(monkeypatch: pytest.MonkeyPatch, script: str, message: str) -> None:
    monkeypatch.setattr(sandbox, "_command", lambda: [sys.executable, "-c", script])
    started = time.monotonic()
    with pytest.raises(HostError) as caught:
        sandbox.run(make_unit(HELLO), HELLO, {}, wall_seconds=60)
    assert caught.value.code == "crashed"
    assert message in caught.value.message
    assert time.monotonic() - started < 20


def test_an_answer_does_not_count_if_the_process_fails_afterwards(monkeypatch: pytest.MonkeyPatch) -> None:
    script = """
import os, sys
from csci.runtime import child
child.os._exit = lambda _: None
child.main()
sys.stdout.flush()
os.kill(os.getpid(), 9) if os.name == "posix" else sys.exit(9)
"""
    monkeypatch.setattr(sandbox, "_command", lambda: [sys.executable, "-c", script])
    with pytest.raises(HostError) as caught:
        sandbox.run(make_unit(HELLO), HELLO, {}, wall_seconds=60)
    assert caught.value.code == "crashed"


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
