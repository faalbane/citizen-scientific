"""Length-prefixed messages between the harness and the sandbox process.

A frame is ``magic, header length, blob count, blob lengths..., header JSON, blobs...``. The harness treats replies as
hostile: whatever broke out of WebAssembly would be sitting at the other end of this pipe. Every size is therefore
checked against a caller-supplied ceiling before anything is allocated.
"""

from __future__ import annotations

import io
import struct
from collections.abc import Sequence
from typing import IO, Any, Final

from csci.canonical import CanonicalError, canonical_json, parse_json

_MAGIC: Final = b"CSCI\x01"
MAX_HEADER_BYTES: Final = 16 * 2**20
MAX_BLOBS: Final = 10_002


class FrameError(ValueError):
    """The peer sent something that is not a valid frame."""


def _read_exactly(stream: IO[bytes], size: int) -> bytes:
    data = io.BytesIO()  # unlike a list of pieces, it does not take the space twice in the end
    while size:
        chunk = stream.read(min(size, 1 << 20))
        if not chunk:
            raise FrameError("stream ended in the middle of a frame")
        size -= data.write(chunk)
    return data.getvalue()


def write_frame(stream: IO[bytes], header: dict[str, Any], blobs: Sequence[bytes]) -> None:
    encoded = canonical_json(header)
    stream.write(_MAGIC + struct.pack("<II", len(encoded), len(blobs)))
    stream.write(struct.pack(f"<{len(blobs)}Q", *map(len, blobs)))
    stream.write(encoded)
    for blob in blobs:
        stream.write(blob)


def read_frame(stream: IO[bytes], max_blob_bytes: int | None = None) -> tuple[dict[str, Any], list[bytes]]:
    if _read_exactly(stream, len(_MAGIC)) != _MAGIC:
        raise FrameError("bad magic")
    header_size, count = struct.unpack("<II", _read_exactly(stream, 8))
    if header_size > MAX_HEADER_BYTES or count > MAX_BLOBS:
        raise FrameError("frame header is too large")
    sizes = struct.unpack(f"<{count}Q", _read_exactly(stream, 8 * count))
    if max_blob_bytes is not None and sum(sizes) > max_blob_bytes:
        raise FrameError(f"frame carries more than {max_blob_bytes} bytes")
    try:
        header = parse_json(_read_exactly(stream, header_size))
    except CanonicalError as exc:
        raise FrameError(str(exc)) from exc
    if not isinstance(header, dict):
        raise FrameError("frame header is not an object")
    return header, [_read_exactly(stream, size) for size in sizes]
