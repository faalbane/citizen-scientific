"""A directory of files named after their own SHA-256.

Used by the hub, the volunteer's cache and the local runner. Because names are digests, a blob can be fetched from
anyone over anything and still be trusted once it has been checked.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
from collections.abc import Collection, Iterable, Iterator
from pathlib import Path
from typing import IO

from csci.canonical import digest_bytes, digest_hex


class BlobError(Exception):
    """A blob could not be stored or read."""


class BlobMismatch(BlobError):
    """The bytes are not the bytes the digest names."""


class BlobTooLarge(BlobError):
    """More bytes arrived than the caller allows."""


class BlobMissing(BlobError, KeyError):
    """No blob with this digest is stored here."""

    def __str__(self) -> str:
        return f"blob {self.args[0]} is not stored here"


class BlobWriter:
    """Receives a blob piece by piece, hashing and counting as it goes."""

    def __init__(self, handle: IO[bytes], max_bytes: int) -> None:
        self._handle = handle
        self._max_bytes = max_bytes
        self._hasher = hashlib.sha256()
        self.size = 0

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self._max_bytes:  # counted as it arrives; a declared length proves nothing
            raise BlobTooLarge(f"blob is larger than {self._max_bytes} bytes")
        self._hasher.update(chunk)
        self._handle.write(chunk)

    def digest(self) -> str:
        return "sha256:" + self._hasher.hexdigest()


class BlobStore:
    """Content-addressed files below ``root``. Safe for concurrent use by threads and processes."""

    def __init__(self, root: Path, *, durable: bool = False) -> None:
        self.root = root
        self._durable = durable  # fsync before a blob becomes visible, for stores a database refers to
        self._incoming = root / "incoming"
        self._incoming.mkdir(parents=True, exist_ok=True)

    def path(self, digest: str) -> Path:
        name = digest_hex(digest)  # validates, so a digest can never be a path traversal
        return self.root / name[:2] / name[2:]

    def __contains__(self, digest: str) -> bool:
        return self.path(digest).is_file()

    def size(self, digest: str) -> int:
        try:
            return self.path(digest).stat().st_size
        except FileNotFoundError:
            raise BlobMissing(digest) from None

    def put(self, data: bytes) -> str:
        digest = digest_bytes(data)
        if digest not in self:
            self.put_stream([data], digest, len(data))
        return digest

    @contextlib.contextmanager
    def writer(self, digest: str, max_bytes: int) -> Iterator[BlobWriter]:
        """Store bytes that claim to be ``digest``. Nothing becomes visible unless the block ends and they really are."""
        target = self.path(digest)
        partial = self._incoming / secrets.token_hex(16)
        try:
            with partial.open("xb") as handle:
                writer = BlobWriter(handle, max_bytes)
                yield writer
                if writer.digest() != digest:
                    raise BlobMismatch(f"content does not match {digest}")
                if self._durable:
                    handle.flush()
                    os.fsync(handle.fileno())
            target.parent.mkdir(exist_ok=True)
            partial.replace(target)
        finally:
            partial.unlink(missing_ok=True)

    def put_stream(self, chunks: Iterable[bytes], digest: str, max_bytes: int) -> int:
        with self.writer(digest, max_bytes) as writer:
            for chunk in chunks:
                writer.write(chunk)
        return writer.size

    def get(self, digest: str) -> bytes:
        """Read a blob and check it. Disks corrupt data and other programs touch files."""
        path = self.path(digest)
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            raise BlobMissing(digest) from None
        if digest_bytes(data) != digest:
            path.unlink(missing_ok=True)
            raise BlobMismatch(f"stored copy of {digest} is corrupt and has been removed")
        with contextlib.suppress(OSError):
            os.utime(path)  # recently used, for trim()
        return data

    def delete(self, digest: str) -> None:
        self.path(digest).unlink(missing_ok=True)

    def __iter__(self) -> Iterator[str]:
        for directory in sorted(self.root.iterdir()):
            if len(directory.name) == 2 and directory.is_dir():
                for entry in sorted(directory.iterdir()):
                    yield f"sha256:{directory.name}{entry.name}"

    def trim(self, max_bytes: int, keep: Collection[str] = ()) -> int:
        """Delete least recently used blobs until at most ``max_bytes`` remain. Returns the bytes freed."""
        entries = []
        for digest in self:
            with contextlib.suppress(FileNotFoundError):
                info = self.path(digest).stat()
                entries.append((info.st_mtime_ns, info.st_size, digest))
        total, freed = sum(size for _, size, _ in entries), 0
        for _, size, digest in sorted(entries):
            if total - freed <= max_bytes:
                break
            if digest not in keep:
                self.delete(digest)
                freed += size
        return freed
