"""Run units in a disposable, locked-down child process.

The harness keeps the signing key, the network and the disk; the child gets the unit's bytes over a pipe and can
only answer on another pipe. Anything it says is treated as untrusted.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from pydantic import ValidationError

from csci.canonical import digest_bytes
from csci.model import Outcome, Unit
from csci.runtime import abi
from csci.runtime.engine import Execution
from csci.runtime.errors import HostError, HostErrorCode
from csci.runtime.frames import FrameError, read_frame, write_frame

_CHILD_ERRORS: Final[frozenset[HostErrorCode]] = frozenset({"engine", "mismatch", "stack_overflow", "unsupported"})
_STDERR_TAIL: Final = 2000


@dataclass(frozen=True)
class SandboxResult:
    execution: Execution
    wall_seconds: float
    lockdown: tuple[str, ...] = field(default=())


def _environment() -> dict[str, str]:
    """A minimal environment: no tokens, no proxies, no user configuration."""
    keep = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "LD_LIBRARY_PATH")  # what Python itself needs to start
    return {name: os.environ[name] for name in keep if name in os.environ}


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
) -> SandboxResult:
    """Execute ``unit`` in a fresh sandbox process, or raise :class:`HostError`."""
    if unit.runtime != abi.RUNTIME_ID:
        raise HostError("unsupported", f"unit needs runtime {unit.runtime!r}, this is {abi.RUNTIME_ID!r}")
    started = time.monotonic()
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.IDLE_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW
    process = subprocess.Popen(
        [sys.executable, "-I", "-m", "csci.runtime.child"],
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
        try:
            paths = sorted(files)
            write_frame(stdin, {"unit": unit.to_wire(), "files": paths}, [wasm, *(files[path] for path in paths)])
            stdin.close()
        except OSError:
            pass  # the child died; reading its reply reports that properly

    def drain() -> None:
        while chunk := stderr.read(4096):
            diagnostics.extend(chunk)
            del diagnostics[:-_STDERR_TAIL]

    helpers = [threading.Thread(target=target, daemon=True) for target in (feed, drain)]
    for helper in helpers:
        helper.start()
    try:
        header, blobs = read_frame(stdout, max_blob_bytes=unit.limits.output_bytes)
        execution, lockdown = _parse_reply(unit, header, blobs)
    except FrameError as exc:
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
    return SandboxResult(execution, time.monotonic() - started, lockdown)


def _parse_reply(unit: Unit, header: dict[str, object], blobs: list[bytes]) -> tuple[Execution, tuple[str, ...]]:
    active = header.get("lockdown")
    if not isinstance(active, list) or not all(isinstance(name, str) for name in active):
        raise HostError("protocol", "malformed lockdown report")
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
    names = header.get("outputs")
    if not isinstance(names, list) or len(names) != len(blobs) or set(names) != outcome.outputs.keys():
        raise HostError("protocol", "outputs do not match the outcome")
    outputs = dict(zip(names, blobs, strict=True))
    if any(digest_bytes(data) != outcome.outputs[name] for name, data in outputs.items()):
        raise HostError("protocol", "output bytes do not match their digests")
    if outcome.fuel > unit.limits.fuel:
        raise HostError("protocol", "outcome claims more fuel than the unit allows")
    return Execution(outcome, outputs), tuple(active)
