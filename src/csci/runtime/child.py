"""The sandbox process. Started by :mod:`csci.runtime.sandbox`, never by hand.

Order matters here: load everything trusted, read the request, drop all privileges, and only then look at the
untrusted module.
"""

from __future__ import annotations

import os
import sys
from typing import BinaryIO

from csci.runtime import lockdown
from csci.runtime.engine import execute, make_engine
from csci.runtime.errors import HostError
from csci.runtime.frames import read_frame, write_frame
from csci.runtime.selftest import warm_up

OVERHEAD_BYTES = 1536 * 2**20


def serve(requests: BinaryIO, replies: BinaryIO) -> None:
    from csci.model import Unit  # noqa: PLC0415 - keeps this module's import graph obvious

    header, blobs = read_frame(requests)
    unit = Unit.from_wire(header["unit"])
    engine = make_engine()
    warm_up(engine)  # force every lazy import and allocation while files can still be opened

    in_transit = 3 * sum(map(len, blobs)) + 3 * unit.limits.output_bytes
    lockdown.limit_memory(unit.limits.memory_bytes, OVERHEAD_BYTES + in_transit)
    active = lockdown.apply()

    try:
        execution = execute(unit, blobs[0], dict(zip(header["files"], blobs[1:], strict=True)), engine=engine)
    except HostError as exc:
        write_frame(replies, {"error": exc.code, "message": exc.message, "lockdown": active}, [])
        return
    names = list(execution.outputs)
    reply = {"outcome": execution.outcome.to_wire(), "outputs": names, "lockdown": active}
    write_frame(replies, reply, [execution.outputs[name] for name in names])


def main() -> None:
    lockdown.die_with_parent()
    lockdown.lower_priority()
    # Keep the reply pipe to ourselves: anything that prints must not corrupt the protocol.
    replies = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    serve(sys.stdin.buffer, replies)
    replies.flush()
    # Skip interpreter teardown. It has nothing left to do that the lockdown would allow.
    os._exit(0)


if __name__ == "__main__":
    main()
