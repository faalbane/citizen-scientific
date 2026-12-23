"""What has to be known about a WebAssembly module, and changed in it, before the engine sees it.

This reads just enough of the binary format for that. Whether a module is valid is for the engine to say.
"""

from __future__ import annotations

from typing import Final, NamedTuple

from csci.runtime import abi

_HEADER_BYTES: Final = 8  # magic number and version
_TABLES: Final = 4  # section numbers
_MEMORIES: Final = 5
_NULLABLE: Final = 0x63  # begins the long form of a type: 63 70 is what 70 (funcref) abbreviates


class _Section(NamedTuple):
    size_field: int  # position of the number that says how long the content is
    start: int
    end: int


def _number(data: bytes, at: int) -> tuple[int, int]:
    """An unsigned LEB128 number and the position behind it."""
    value = 0
    for shift in range(0, 35, 7):
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, at
    raise ValueError("a number is too long")


def _encoded(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes([*out, value])


def _section(wasm: bytes, wanted: int) -> _Section | None:
    at = _HEADER_BYTES
    while at < len(wasm):
        size, start = _number(wasm, at + 1)
        if wasm[at] == wanted:
            return _Section(at + 1, start, start + size)
        at = start + size
    return None


def room_to_grow(wasm: bytes, limit: int) -> int:
    """By how many bytes the module's memory can grow, if it may have ``limit`` bytes. ``limit`` if it makes no sense."""
    try:
        section = _section(wasm, _MEMORIES)
        if section is None:
            return limit
        _, flags_at = _number(wasm, section.start)
        minimum, at = _number(wasm, flags_at + 1)
        most = limit
        if wasm[flags_at] & 1:
            maximum, _ = _number(wasm, at)
            most = min(limit, maximum * abi.WASM_PAGE)
    except (IndexError, ValueError):
        return limit
    return max(most - minimum * abi.WASM_PAGE, 0)


def with_fixed_tables(wasm: bytes) -> bytes:
    """The same module, which must be valid, except that no table can become larger than it is at the start.

    Unlike memory, tables cannot be reserved in advance. ``table.grow`` would fail on a computer that is short of memory,
    and the kernel would see that and return a different result. So it always fails. Compilers never use it: they declare a
    maximum that equals the size, or, like Go's, none.
    """
    section = _section(wasm, _TABLES)
    if section is None:
        return wasm
    count, at = _number(wasm, section.start)
    content = bytearray(wasm[section.start : at])
    for _ in range(count):
        flags_at = at + (2 if wasm[at] == _NULLABLE else 1)
        _, end = _number(wasm, flags_at + 1)
        size = wasm[flags_at + 1 : end]
        content += wasm[at:flags_at] + b"\1" + size + size
        at = _number(wasm, end)[1] if wasm[flags_at] else end  # behind the maximum, if there was one
    return wasm[: section.size_field] + _encoded(len(content)) + bytes(content) + wasm[section.end :]
