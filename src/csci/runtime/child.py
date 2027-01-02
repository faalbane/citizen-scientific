"""The sandbox process. Started by :mod:`csci.runtime.sandbox`, never by hand.

Order matters here: load everything trusted, read the request, drop all privileges, and only then look at the
untrusted module.
"""

from __future__ import annotations

import gc
import os
import sys
import threading
from typing import IO

import wasmtime

from csci.model import Unit
from csci.runtime import binary, engine, lockdown
from csci.runtime.errors import HostError
from csci.runtime.frames import read_frame, write_frame
from csci.runtime.selftest import warm_up


def _exit_when_abandoned(requests: IO[bytes]) -> None:
    """End this process as soon as the harness is gone, however it went.

    The harness keeps its end of our stdin open while it wants an answer. Without this, a harness killed by force
    would leave a volunteer's core running at full load for hours.
    """

    def watch() -> None:
        requests.read(1)
        os._exit(1)

    threading.Thread(target=watch, name="csci-lifeline", daemon=True).start()


def _loadable(target: wasmtime.Engine, compiled: bytes) -> bool:
    try:
        wasmtime.Module.deserialize(target, compiled)
    except wasmtime.WasmtimeError:
        return False
    return True


def serve(requests: IO[bytes], replies: IO[bytes]) -> None:
    header, blobs = read_frame(requests)
    unit = Unit.from_wire(header["unit"])
    wasm, compiled, *contents = blobs
    files = {path: contents[index] for path, index in header["files"].items()}
    # Compile on this thread only. A compiler thread pool would be started before the lockdown and stay outside it.
    warm_up(engine.make_engine(0, parallel_compilation=False))  # so that nothing has to be loaded later
    gc.collect()  # what the engine leaves behind refers to itself, and would count against the limit until noticed
    # The one thing that has to be known about the module before: two numbers, which are looked up without any native code. On ARM
    # Macs, making an engine takes a message to the kernel, and afterwards this process cannot send one to anybody.
    room = binary.room_to_grow(wasm, unit.limits.memory_bytes)
    prepared = engine.make_engine(room, parallel_compilation=False)
    lockdown.limit_memory(header["memory_bytes"])
    active = lockdown.apply()
    _exit_when_abandoned(requests)  # after the lockdown, so this thread is confined too

    # From here on, assume the module is hostile.
    if header["only_compile"]:
        write_frame(replies, {"lockdown": active}, [engine.precompile(prepared, wasm) or b""])
        return
    if compiled and not _loadable(prepared, compiled):
        write_frame(replies, {"stale": True, "lockdown": active}, [])
        return
    try:
        execution = engine.execute(unit, wasm, files, engine=prepared, compiled=compiled or None)
    except HostError as exc:
        write_frame(replies, {"error": exc.code, "message": exc.message, "lockdown": active}, [])
        return
    names = list(execution.outputs)
    hints = execution.diagnostics
    reply = {
        "outcome": execution.outcome.to_wire(),
        "outputs": names,
        "lockdown": active,
        "peak_memory_bytes": hints.peak_memory_bytes,
        "missing_files": list(hints.missing_files),
        "refused_files": list(hints.refused_files),
        "unused_inputs": list(hints.unused_inputs[:20]),
    }
    write_frame(replies, reply, [execution.outputs[name] for name in names])


def _fail_stop(_: object) -> None:
    os._exit(70)


def main() -> None:
    # An exception that strikes in the instant before a host function's own error handling would be printed, dropped, and
    # reported to the guest as a successful call. Die instead: no answer is better than a wrong one.
    sys.unraisablehook = _fail_stop
    lockdown.end_with_the_harness()
    lockdown.lower_priority()
    # Keep the reply pipe to ourselves: anything that prints must not corrupt the protocol.
    replies = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    serve(sys.stdin.buffer, replies)
    replies.flush()
    # Skip interpreter teardown. It has nothing left to do that the lockdown would allow.
    os._exit(0)
