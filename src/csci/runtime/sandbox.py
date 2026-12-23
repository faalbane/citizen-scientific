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
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pydantic import ValidationError

from csci.canonical import digest_bytes
from csci.model import Outcome, Unit
from csci.runtime import abi
from csci.runtime.engine import Diagnostics, Execution
from csci.runtime.errors import HostError, HostErrorCode
from csci.runtime.frames import FrameError, read_frame, write_frame

_CHILD_ERRORS: Final[frozenset[HostErrorCode]] = frozenset({"engine", "mismatch", "stack_overflow", "unsupported"})
_STDERR_TAIL: Final = 2000
_KEPT_VARIABLES: Final = (
    *("PATH", "SYSTEMROOT", "TEMP", "TMP", "LD_LIBRARY_PATH"),  # Python needs them to start
    *("PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432"),  # the engine asks Windows for the kind of processor
)

# Isolated mode ignores the caller's environment, current directory and per-user packages, so hand over the import path
# explicitly. That keeps `pip install --user` working without trusting PYTHONPATH.
_BOOTSTRAP: Final = "import sys; sys.path[:0] = sys.argv[1:]; from csci.runtime.child import main; main()"


@dataclass(frozen=True)
class SandboxResult:
    execution: Execution
    wall_seconds: float
    lockdown: tuple[str, ...] = field(default=())


class CompileCache:
    """Native code of large kernels, so an interpreter such as CPython is compiled once and not for every task.

    Entries are produced and consumed only by sandbox processes; the harness never loads them. An entry is filed under
    the kernel that was being run, so a hostile kernel can corrupt nobody's results but its own.
    """

    MIN_KERNEL_BYTES: Final = 2**20  # smaller kernels compile faster than they could be read back
    MAX_ENTRY_BYTES: Final = 512 * 2**20

    def __init__(self, root: Path, max_bytes: int = 2**30) -> None:
        self._root = root
        self._max_bytes = max_bytes
        root.mkdir(parents=True, exist_ok=True)

    def _path(self, kernel: str, memory_bytes: int) -> Path:
        # The memory limit is compiled into the code's bounds checks.
        key = f"{kernel}\n{memory_bytes}\n{abi.RUNTIME_ID}\n{sys.platform}\n{platform.machine()}"
        return self._root / f"{hashlib.sha256(key.encode()).hexdigest()}.cwasm"

    def get(self, kernel: str, memory_bytes: int) -> bytes:
        path = self._path(kernel, memory_bytes)
        try:
            data = path.read_bytes()
            os.utime(path)
        except OSError:
            return b""
        return data

    def put(self, kernel: str, memory_bytes: int, compiled: bytes) -> None:
        partial = self._root / f"{secrets.token_hex(8)}.partial"
        try:
            partial.write_bytes(compiled)
            partial.replace(self._path(kernel, memory_bytes))
            entries = sorted(self._root.glob("*.cwasm"), key=lambda path: path.stat().st_mtime, reverse=True)
            total = 0
            for path in entries:
                total += path.stat().st_size
                if total > self._max_bytes:
                    path.unlink(missing_ok=True)
        except OSError:
            pass  # a cache that cannot be written only costs time
        finally:
            with contextlib.suppress(OSError):
                partial.unlink(missing_ok=True)


def _environment() -> dict[str, str]:
    """A minimal environment: no tokens, no proxies, no user configuration."""
    return {name: os.environ[name] for name in _KEPT_VARIABLES if name in os.environ}


def _command() -> list[str]:
    importable = [entry for entry in sys.path if entry and Path(entry).is_absolute()]
    return [sys.executable, "-I", "-c", _BOOTSTRAP, *importable]


class _Watchdog:
    """Kills the child when time is up or the caller gives up."""

    def __init__(self, process: subprocess.Popen[bytes], seconds: float, cancel: threading.Event | None) -> None:
        self.reason: HostErrorCode | None = None
        self._process = process
        self._deadline = time.monotonic() + seconds
        self._cancel = cancel
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, name="csci-watchdog", daemon=True)
        self._thread.start()

    def _watch(self) -> None:
        while not self._done.wait(0.1):
            if self._cancel is not None and self._cancel.is_set():
                self.reason = "cancelled"
            elif time.monotonic() >= self._deadline:
                self.reason = "timeout"
            else:
                continue
            self._process.kill()
            return

    def stop(self) -> None:
        self._done.set()
        self._thread.join()


def run(
    unit: Unit,
    wasm: bytes,
    files: Mapping[str, bytes],
    *,
    wall_seconds: float,
    cancel: threading.Event | None = None,
    cache: CompileCache | None = None,
) -> SandboxResult:
    """Execute ``unit`` in a fresh sandbox process, or raise :class:`HostError`."""
    if unit.runtime != abi.RUNTIME_ID:
        raise HostError("unsupported", f"unit needs runtime {unit.runtime!r}, this is {abi.RUNTIME_ID!r}")
    started = time.monotonic()
    keep_compiled = cache is not None and len(wasm) >= CompileCache.MIN_KERNEL_BYTES
    compiled = cache.get(unit.kernel, unit.limits.memory_bytes) if cache is not None and keep_compiled else b""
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
    assert process.stdin is not None and process.stdout is not None and process.stderr is not None
    stdin, stdout, stderr = process.stdin, process.stdout, process.stderr
    watchdog = _Watchdog(process, wall_seconds, cancel)
    diagnostics = bytearray()

    def feed() -> None:
        paths = sorted(files)
        header = {"unit": unit.to_wire(), "files": paths, "keep_compiled": keep_compiled}
        with contextlib.suppress(OSError):  # the child died; reading its reply reports that properly
            write_frame(stdin, header, [wasm, compiled, *(files[path] for path in paths)])
            stdin.flush()  # and keep it open: the child takes a closed stdin as the harness being gone

    def drain() -> None:
        while chunk := stderr.read(4096):
            diagnostics.extend(chunk)
            del diagnostics[:-_STDERR_TAIL]

    helpers = [threading.Thread(target=target, daemon=True) for target in (feed, drain)]
    for helper in helpers:
        helper.start()
    ceiling = unit.limits.output_bytes + (CompileCache.MAX_ENTRY_BYTES if keep_compiled else 0)
    try:
        header, blobs = read_frame(stdout, max_blob_bytes=ceiling)
        if process.wait(timeout=30) != 0:
            raise FrameError("the sandbox process failed after answering")
        fresh, execution, lockdown = _parse_reply(unit, header, blobs)
    except (FrameError, subprocess.TimeoutExpired) as exc:
        process.kill()
        process.wait()
        watchdog.stop()
        if watchdog.reason is not None:
            raise HostError(watchdog.reason, f"stopped after {time.monotonic() - started:.0f} s") from exc
        for helper in helpers:
            helper.join(1)
        detail = diagnostics.decode("utf-8", "replace").strip() or f"exit status {process.returncode}"
        raise HostError("crashed", detail) from exc
    finally:
        process.kill()
        process.wait()
        watchdog.stop()
        for helper in helpers:
            helper.join(1)
        for stream in (stdin, stdout, stderr):
            with contextlib.suppress(OSError):
                stream.close()
    if fresh and cache is not None:
        cache.put(unit.kernel, unit.limits.memory_bytes, fresh)
    return SandboxResult(execution, time.monotonic() - started, lockdown)


def _strings(header: dict[str, Any], name: str) -> tuple[str, ...]:
    value = header.get(name)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise HostError("protocol", f"malformed {name} from sandbox")
    return tuple(value)


def _parse_reply(unit: Unit, header: dict[str, Any], blobs: list[bytes]) -> tuple[bytes, Execution, tuple[str, ...]]:
    active = _strings(header, "lockdown")
    if "error" in header:
        code, message = header["error"], str(header.get("message"))[:_STDERR_TAIL]
        for known in _CHILD_ERRORS:
            if code == known:
                raise HostError(known, message)
        raise HostError("protocol", "unknown error code from sandbox")
    try:
        outcome = Outcome.from_wire(header.get("outcome"))
    except ValidationError as exc:
        raise HostError("protocol", "malformed outcome from sandbox") from exc
    names = _strings(header, "outputs")
    if len(blobs) != len(names) + 1 or len(set(names)) != len(names) or set(names) != outcome.outputs.keys():
        raise HostError("protocol", "outputs do not match the outcome")
    fresh, *contents = blobs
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
        unused_inputs=_strings(header, "unused_inputs"),
    )
    return fresh, Execution(outcome, outputs, hints), active
