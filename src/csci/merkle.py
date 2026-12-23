"""Append-only Merkle log: RFC 6962 hashing, inclusion proofs and consistency proofs.

The same construction as Certificate Transparency. The hub appends one leaf per accepted result. An
*inclusion* proof shows a receipt is in the log; a *consistency* proof shows a newer log only appended to an
older one. Volunteers keep the last checkpoint they saw and ask for the latter, so a hub that rewrites
history is caught by its own workers.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import Final, Protocol

HASH_SIZE: Final = 32
PORTION: Final = 2**16
EMPTY_ROOT: Final = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def parents(hashes: bytes) -> bytes:
    """The next level of a tree: one hash for every two, one after the other. A last one without a partner is left out."""
    found, step = bytearray(), 2 * HASH_SIZE
    whole = len(hashes) - len(hashes) % step
    for start in range(0, whole, PORTION * step):  # because millions of small objects take a lot of memory
        end = min(start + PORTION * step, whole)
        found += b"".join([hashlib.sha256(b"\x01" + hashes[at : at + step]).digest() for at in range(start, end, step)])
    return bytes(found)


def _split(n: int) -> int:
    """Largest power of two strictly smaller than ``n`` (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


class HashReader(Protocol):
    """Reads the hash of the complete subtree at ``level`` whose leftmost leaf is ``index << level``."""

    def __call__(self, level: int, index: int) -> bytes: ...


def stored_hashes_for_append(index: int, leaf: bytes, read: HashReader) -> list[tuple[int, int, bytes]]:
    """Every (level, index, hash) that becomes complete when leaf number ``index`` is appended.

    Persisting these makes roots and proofs O(log n) lookups instead of O(n) hashing.
    """
    out = [(0, index, leaf)]
    level, position, current = 0, index, leaf
    while position & 1:
        current = node_hash(read(level, position - 1), current)
        level, position = level + 1, position >> 1
        out.append((level, position, current))
    return out


def _range_hash(start: int, end: int, read: HashReader) -> bytes:
    """Root of leaves [start, end), where start is a multiple of the enclosing power of two."""
    width = end - start
    if width & (width - 1) == 0:
        level = width.bit_length() - 1
        return read(level, start >> level)
    middle = start + _split(width)
    return node_hash(_range_hash(start, middle, read), _range_hash(middle, end, read))


def root_hash(size: int, read: HashReader) -> bytes:
    if size < 0:
        raise ValueError("tree size cannot be negative")
    return EMPTY_ROOT if size == 0 else _range_hash(0, size, read)


def inclusion_proof(index: int, size: int, read: HashReader) -> list[bytes]:
    if not 0 <= index < size:
        raise ValueError(f"leaf {index} is not in a tree of size {size}")

    def path(m: int, start: int, end: int) -> list[bytes]:
        if end - start == 1:
            return []
        middle = start + _split(end - start)
        if m < middle:
            return [*path(m, start, middle), _range_hash(middle, end, read)]
        return [*path(m, middle, end), _range_hash(start, middle, read)]

    return path(index, 0, size)


def consistency_proof(first: int, second: int, read: HashReader) -> list[bytes]:
    if not 0 <= first <= second:
        raise ValueError(f"no consistency proof from size {first} to size {second}")
    if first in (0, second):
        return []

    def subproof(m: int, start: int, end: int, complete: bool) -> list[bytes]:
        if m == end:
            return [] if complete else [_range_hash(start, end, read)]
        middle = start + _split(end - start)
        if m <= middle:
            return [*subproof(m, start, middle, complete), _range_hash(middle, end, read)]
        return [*subproof(m, middle, end, False), _range_hash(start, middle, read)]

    return subproof(first, 0, second, True)


def _well_formed(hashes: Sequence[bytes]) -> bool:
    return all(isinstance(h, bytes) and len(h) == HASH_SIZE for h in hashes)


def verify_inclusion(index: int, size: int, leaf: bytes, proof: Sequence[bytes], root: bytes) -> bool:
    """RFC 9162 §2.1.3.2."""
    if not 0 <= index < size or not _well_formed([leaf, root, *proof]):
        return False
    fn, sn, current = index, size - 1, leaf
    for sibling in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            current = node_hash(sibling, current)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            current = node_hash(current, sibling)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and current == root


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, proof: Sequence[bytes]) -> bool:
    """RFC 9162 §2.1.4.2."""
    if not 0 <= first <= second or not _well_formed([first_root, second_root, *proof]):
        return False
    if first == second:
        return not proof and first_root == second_root
    if first == 0:
        # Every log extends the empty log; the old root must really be the empty root.
        return not proof and first_root == EMPTY_ROOT
    path = list(proof)
    if first & (first - 1) == 0:
        path.insert(0, first_root)
    if not path:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for sibling in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(sibling, fr), node_hash(sibling, sr)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = node_hash(sr, sibling)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and fr == first_root and sr == second_root


class MemoryTree:
    """An in-memory log, for tests, simulations and offline tooling."""

    def __init__(self) -> None:
        self._hashes: dict[tuple[int, int], bytes] = {}
        self.size = 0

    def append(self, data: bytes) -> int:
        index = self.size
        for level, position, value in stored_hashes_for_append(index, leaf_hash(data), self.read):
            self._hashes[level, position] = value
        self.size += 1
        return index

    def read(self, level: int, index: int) -> bytes:
        return self._hashes[level, index]

    def root(self, size: int | None = None) -> bytes:
        return root_hash(self.size if size is None else size, self.read)
