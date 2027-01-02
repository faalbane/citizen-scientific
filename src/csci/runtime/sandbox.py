"""Run units in a disposable, locked-down child process.

The harness keeps the signing key, the network and the disk; the child gets the unit's bytes over a pipe and can
only answer on another pipe. Anything it says is treated as untrusted.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import platform
import secrets
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from csci.canonical import digest_bytes
from csci.model import Limits, Outcome, Unit
from csci.runtime import abi
from csci.runtime.engine import Diagnostics, Execution
from csci.runtime.errors import HostError, HostErrorCode
from csci.runtime.frames import FrameError, read_frame, write_frame
from csci.runtime.lockdown import footprint, lower_group_priority

# What the sandbox process needs besides the kernel's own memory. Small kernels take about 110 MiB, half of it the stack that
# is reserved for deep recursion. The compiler needs up to ten times the size of the kernel, which itself exists three times.
OVERHEAD_BYTES: Final = 160 * 2**20
_COMPILER_FACTOR: Final = 14
_UNCOUNTED_COPIES: Final = 2 if sys.platform == "linux" else 1  # of the machine code
_CHECKSUM_BYTES: Final = hashlib.sha256().digest_size
_OUT_OF_MEMORY: Final = (
    "memory allocation",
    "failed to allocate",
    "Cannot allocate memory",
    "out-of-memory",
    "MemoryError",
)

_CHILD_ERRORS: Final[frozenset[HostErrorCode]] = frozenset({"engine", "mismatch", "stack_overflow", "unsupported"})
_STDERR_TAIL: Final = 2000
_LOOK_SECONDS: Final = 0.02 if sys.platform == "darwin" else 0.1  # there, this is also what keeps the limit for memory
_KEPT_VARIABLES: Final = (
    *("PATH", "SYSTEMROOT", "TEMP", "TMP", "LD_LIBRARY_PATH"),  # Python needs them to start
    *("PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432"),  # the engine asks Windows for the kind of processor
)

# On ARM Macs, malloc() keeps what is freed for later, in a list that it shares with the kernel. When the list is full, it sends
# the kernel a message, and ends the process if it may not do that. This setting, documented in malloc(3), makes it do without.
_ALLOCATOR: Final = {"MallocLargeCache": "0"} if sys.platform == "darwin" else {}

# Isolated mode ignores the caller's environment, current directory and per-user packages, so hand over the import path
# explicitly. That keeps `pip install --user` working without trusting PYTHONPATH.
_BOOTSTRAP: Final = "import sys; sys.path[:0] = sys.argv[1:]; from csci.runtime.child import main; main()"


@dataclass(frozen=True)
class SandboxResult:
    execution: Execution
    wall_seconds: float
    lockdown: tuple[str, ...] = field(default=())


def _for_sandbox(limits: Limits, kernel_bytes: int, input_bytes: int) -> int:
    """What the sandbox process may use. On Linux, it cannot use more."""
    kernel = _COMPILER_FACTOR * kernel_bytes
    return OVERHEAD_BYTES + limits.memory_bytes + kernel + input_bytes * 5 // 4 + limits.output_bytes * 5 // 2


def memory_needed(limits: Limits, kernel_bytes: int = 0, input_bytes: int = 0) -> int:
    """Memory to set aside for :func:`run`: for the sandbox process and for what this side of the pipe keeps meanwhile.

    A file with several names counts once. Without the sizes, this is the least that will be needed.
    """
    return _for_sandbox(limits, kernel_bytes, input_bytes) + kernel_bytes + input_bytes + limits.output_bytes


class CompileCache:
    """Native code of large kernels, so an interpreter such as CPython is compiled once and not for every task.

    Entries are produced and consumed only by sandbox processes; the harness never loads them. An entry is filed under
    the kernel that was being run, so a hostile kernel can corrupt nobody's results but its own. It begins with a checksum:
    a single bit that changed on the disk could otherwise change results, on a hub even those of the referee.
    """

    MIN_KERNEL_BYTES: Final = 2**16  # smaller kernels compile faster than they could be read back
    MAX_ENTRY_BYTES: Final = 512 * 2**20

    def __init__(self, root: Path, max_bytes: int = 2**30) -> None:
        self._root = root
        self._max_bytes = max_bytes
        root.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self._tidy()

    def _tidy(self, room_for: int = 0) -> None:
        """Delete what was used longest ago until the rest fits, and what a process that was killed left half written."""
        for leftover in self._root.glob("*.partial"):
            if leftover.stat().st_mtime < time.time() - 86400:
                leftover.unlink(missing_ok=True)
        entries = [(path.stat().st_mtime, path.stat().st_size, path) for path in self._root.glob("*.cwasm")]
        total = room_for
        for _, size, path in sorted(entries, reverse=True):
            total += size
            if total > self._max_bytes:
                path.unlink(missing_ok=True)

    def _path(self, kernel: str) -> Path:
        key = f"{kernel}\n{abi.RUNTIME_ID}\n{sys.platform}\n{platform.machine()}"
        return self._root / f"{hashlib.sha256(key.encode()).hexdigest()}.cwasm"

    def get(self, kernel: str) -> bytes:
        path = self._path(kernel)
        try:
            with path.open("rb") as file:
                checksum, compiled = file.read(_CHECKSUM_BYTES), file.read()
            os.utime(path)
        except OSError:
            return b""
        return compiled if hashlib.sha256(compiled).digest() == checksum else b""

    def put(self, kernel: str, compiled: bytes) -> None:
        size = _CHECKSUM_BYTES + len(compiled)
        if size > self._max_bytes:
            return
        partial = self._root / f"{secrets.token_hex(8)}.partial"
        try:
            self._tidy(room_for=size)
            with partial.open("wb") as file:
                file.write(hashlib.sha256(compiled).digest())
                file.write(compiled)
            partial.replace(self._path(kernel))
        except OSError:
            pass  # a cache that cannot be written only costs time
        finally:
            with contextlib.suppress(OSError):
                partial.unlink(missing_ok=True)


def _environment() -> dict[str, str]:
    """A minimal environment: no tokens, no proxies, no user configuration."""
    return {name: os.environ[name] for name in _KEPT_VARIABLES if name in os.environ} | _ALLOCATOR


def _command() -> list[str]:
    importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
    return [sys.executable, "-I", "-c", _BOOTSTRAP, *importable]


class _Watchdog:
    """Kills the child when time is up, the caller gives up or it takes too much memory, and makes it give way to others."""

    def __init__(
        self, process: subprocess.Popen[bytes], deadline: float, cancel: threading.Event | None, memory_bytes: int
    ) -> None:
        self.reason: HostErrorCode | None = None
        self.taken = 0  # memory in bytes, if that was the reason
        self._process = process
        self._deadline = deadline
        self._cancel = cancel
        self._memory_bytes = memory_bytes
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, name="csci-watchdog", daemon=True)
        self._thread.start()

    def _watch(self) -> None:
        gives_way = sys.platform != "linux"  # elsewhere it does already
        while not self._done.wait(_LOOK_SECONDS):
            gives_way = gives_way or lower_group_priority(self._process.pid)
            if self._cancel is not None and self._cancel.is_set():
                self.reason = "cancelled"
            elif awake() >= self._deadline:
                self.reason = "timeout"
            elif (taken := footprint(self._process.pid)) > self._memory_bytes:
                self.reason, self.taken = "crashed", taken
            else:
                continue
            self._process.kill()
            return

    def stop(self) -> None:
        self._done.set()
        self._thread.join()


_running: Final[set[subprocess.Popen[bytes]]] = set()
_running_lock: Final = threading.Lock()
_paused_seconds: Final = [0.0]  # in a list because it changes


def awake() -> float:
    """Seconds on a clock that stands still during :func:`paused`."""
    with _running_lock:
        return time.monotonic() - _paused_seconds[0]


@contextlib.contextmanager
def paused() -> Iterator[None]:
    """Stop all sandbox processes that this process has started, and let them go on when the block ends. POSIX only."""
    with _running_lock:
        began = time.monotonic()
        for process in _running:
            process.send_signal(signal.SIGSTOP)
        try:
            yield
        finally:
            _paused_seconds[0] += time.monotonic() - began
            for process in _running:
                process.send_signal(signal.SIGCONT)


def run(
    unit: Unit,
    wasm: bytes,
    files: Mapping[str, bytes],
    *,
    wall_seconds: float,
    cancel: threading.Event | None = None,
    cache: CompileCache | None = None,
) -> SandboxResult:
    """Execute ``unit`` in a fresh sandbox process, or raise :class:`HostError`. Takes up to :func:`memory_needed`.

    A large kernel is compiled before that, in a process of its own. Much of what the compiler uses is not given back before
    the process ends, and then the kernel's own memory, which is reserved as a whole, would not fit next to it.
    """
    if unit.runtime != abi.RUNTIME_ID:
        raise HostError("unsupported", f"unit needs runtime {unit.runtime!r}, this is {abi.RUNTIME_ID!r}")
    started = awake()
    distinct = {unit.files[path]: data for path, data in files.items()}  # one file may have many names
    position = {digest: index for index, digest in enumerate(distinct)}
    cap = _for_sandbox(unit.limits, len(wasm), sum(map(len, distinct.values())))
    header = {
        "unit": unit.to_wire(),
        "files": {path: position[unit.files[path]] for path in files},
        "only_compile": False,
        "memory_bytes": cap,
    }

    is_large = len(wasm) >= CompileCache.MIN_KERNEL_BYTES
    compiled = cache.get(unit.kernel) if cache is not None and is_large else b""
    for _ in range(2):
        if is_large and not compiled:
            request = {**header, "files": {}, "only_compile": True}
            _, answer = _ask(request, [wasm, b""], CompileCache.MAX_ENTRY_BYTES, started, wall_seconds, cancel)
            if len(answer) != 1:
                raise HostError("protocol", "malformed answer from sandbox")
            compiled = answer[0]
            if cache is not None and compiled:
                cache.put(unit.kernel, compiled)
        contents = [wasm, compiled, *distinct.values()]
        # Machine code exists once more here, and once more there, where the system does not count it if it is Linux.
        request = {**header, "memory_bytes": max(cap - _UNCOUNTED_COPIES * len(compiled), 0)}
        reply, answer = _ask(request, contents, unit.limits.output_bytes, started, wall_seconds, cancel)
        if "stale" not in reply:
            execution, lockdown = _parse_reply(unit, reply, answer)
            return SandboxResult(execution, awake() - started, lockdown)
        compiled = b""  # it was made for another processor, or by another build of the engine
    raise HostError("engine", "this computer cannot load what it has just compiled")


def _ask(
    header: dict[str, Any],
    blobs: list[bytes],
    ceiling: int,
    started: float,
    wall_seconds: float,
    cancel: threading.Event | None,
) -> tuple[dict[str, Any], list[bytes]]:
    """Give ``header`` and ``blobs`` to a new sandbox process and return its answer, of up to ``ceiling`` bytes."""
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.IDLE_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW
    process = subprocess.Popen(
        _command(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_environment(),
        creationflags=flags,
        start_new_session=sys.platform != "win32",  # a Ctrl-C at the terminal is for the harness to handle
    )
    with _running_lock:
        _running.add(process)
    assert process.stdin is not None and process.stdout is not None and process.stderr is not None
    stdin, stdout, stderr = process.stdin, process.stdout, process.stderr
    watchdog = _Watchdog(process, started + wall_seconds, cancel, header["memory_bytes"])
    diagnostics = bytearray()

    def feed() -> None:
        with contextlib.suppress(OSError):  # the child died; reading its reply reports that properly
            write_frame(stdin, header, blobs)
            stdin.flush()  # and keep it open: the child takes a closed stdin as the harness being gone

    def drain() -> None:
        while chunk := stderr.read(4096):
            diagnostics.extend(chunk)
            del diagnostics[:-_STDERR_TAIL]

    helpers = [threading.Thread(target=target, daemon=True) for target in (feed, drain)]
    for helper in helpers:
        helper.start()
    try:
        reply, answer = read_frame(stdout, max_blob_bytes=ceiling)
        if process.wait(timeout=30) != 0:
            raise FrameError("the sandbox process failed after answering")
        _check_for_errors(reply, header)
        return reply, answer
    except (FrameError, subprocess.TimeoutExpired) as exc:
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=1)  # to see how it ended, if it did so by itself
        status = process.returncode
        process.kill()
        process.wait()
        watchdog.stop()
        if watchdog.taken:
            detail = f"out-of-memory: it was stopped at {watchdog.taken // 2**20} MiB"
            raise HostError("crashed", _explained(detail, header)) from exc
        if watchdog.reason is not None:
            raise HostError(watchdog.reason, f"stopped after {awake() - started:.0f} s") from exc
        for helper in helpers:
            helper.join(1)
        detail = diagnostics.decode("utf-8", "replace").strip()
        if sys.platform != "win32" and status == -signal.SIGKILL:
            detail = "the system killed the sandbox process, probably because this computer ran out of memory"
        raise HostError("crashed", _explained(detail or f"exit status {status}", header)) from exc
    finally:
        with _running_lock:
            _running.discard(process)
        process.kill()
        process.wait()
        watchdog.stop()
        for helper in helpers:
            helper.join(1)
        for stream in (stdin, stdout, stderr):
            with contextlib.suppress(OSError):
                stream.close()


def _explained(detail: str, request: dict[str, Any]) -> str:
    """``detail`` as it is, unless it is one of the many ways to say that the sandbox process ran into its memory limit."""
    for line in detail.splitlines():
        if any(sign in line for sign in _OUT_OF_MEMORY):
            most = (
                f"the {request['memory_bytes'] // 2**20} MiB that the sandbox gets for this task ({line.strip()[:200]})"
            )
            if request["only_compile"]:
                return f"compiling the kernel takes more than {most}. A higher memory limit for the task helps"
            return (
                f"this takes more than {most}. If it was compiling the kernel, a higher memory limit for the task helps"
            )
    return detail


def _strings(header: dict[str, Any], name: str) -> tuple[str, ...]:
    value = header.get(name)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise HostError("protocol", f"malformed {name} from sandbox")
    return tuple(value)


def _check_for_errors(header: dict[str, Any], request: dict[str, Any]) -> None:
    if "error" in header:
        code, message = header["error"], str(header.get("message"))[:_STDERR_TAIL]
        for known in _CHILD_ERRORS:
            if code == known:
                raise HostError(known, _explained(message, request))
        raise HostError("protocol", "unknown error code from sandbox")


def _parse_reply(unit: Unit, header: dict[str, Any], contents: list[bytes]) -> tuple[Execution, tuple[str, ...]]:
    active = _strings(header, "lockdown")
    try:
        outcome = Outcome.from_wire(header.get("outcome"))
    except ValidationError as exc:
        raise HostError("protocol", "malformed outcome from sandbox") from exc
    names = _strings(header, "outputs")
    if len(contents) != len(names) or len(set(names)) != len(names) or set(names) != outcome.outputs.keys():
        raise HostError("protocol", "outputs do not match the outcome")
    outputs = dict(zip(names, contents, strict=True))
    if sum(map(len, contents)) > unit.limits.output_bytes:
        raise HostError("protocol", "outputs exceed the unit's limit")
    if any(digest_bytes(data) != outcome.outputs[name] for name, data in outputs.items()):
        raise HostError("protocol", "output bytes do not match their digests")
    if outcome.fuel > unit.limits.fuel:
        raise HostError("protocol", "outcome claims more fuel than the unit allows")
    peak = header.get("peak_memory_bytes")
    hints = Diagnostics(
        peak_memory_bytes=peak if isinstance(peak, int) else 0,
        missing_files=_strings(header, "missing_files"),
        refused_files=_strings(header, "refused_files"),
        unused_inputs=_strings(header, "unused_inputs"),
    )
    return Execution(outcome, outputs, hints), active
