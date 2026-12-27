"""A directory of files named after their own SHA-256.

Used by the hub, the volunteer's cache and the local runner. Because names are digests, a blob can be fetched from
anyone over anything and still be trusted once it has been checked.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import time
from collections.abc import Collection, Iterable, Iterator
from pathlib import Path
from typing import Final, Self

from csci.canonical import digest_bytes, digest_hex, is_digest
from csci.paths import patiently

ABANDONED_SECONDS: Final = 24 * 3600
BLOCK_BYTES = 4096


def on_disk(size: int) -> int:
    """What a file of ``size`` bytes takes on most disks. With thousands of small files, that is many times as much."""
    return -(-size // BLOCK_BYTES) * BLOCK_BYTES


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
    """Receives a blob piece by piece, hashing and counting as it goes. Nothing becomes visible before :meth:`commit`."""

    def __init__(self, target: Path, partial: Path, digest: str, max_bytes: int, *, durable: bool) -> None:
        self._target = target
        self._partial = partial
        self._digest = digest
        self._max_bytes = max_bytes
        self._durable = durable
        self._hasher = hashlib.sha256()
        self._handle = partial.open("xb")
        self.size = 0

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self._max_bytes:  # counted as it arrives; a declared length proves nothing
            raise BlobTooLarge(f"blob is larger than {self._max_bytes} bytes")
        self._hasher.update(chunk)
        self._handle.write(chunk)

    def commit(self) -> None:
        """Make the blob visible if it is what it claims to be. May wait for the disk for a while."""
        if "sha256:" + self._hasher.hexdigest() != self._digest:
            raise BlobMismatch(f"content does not match {self._digest}")
        self._handle.flush()
        if self._durable:
            os.fsync(self._handle.fileno())
        self._handle.close()
        self._target.parent.mkdir(exist_ok=True)
        patiently(self._put_in_place)
        if self._durable:
            _sync_directory(self._target.parent)  # the name, too, has to survive a power cut
            _sync_directory(self._target.parent.parent)

    def _put_in_place(self) -> None:
        try:
            self._partial.replace(self._target)
        except PermissionError:
            # Windows does not replace a file that somebody is reading. But then it is there, and its name says what is in it.
            if not self._target.is_file():
                raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        try:
            self._handle.close()  # writes what is still buffered, so this fails too when the disk is full
        finally:
            self._partial.unlink(missing_ok=True)


def _sync_directory(path: Path) -> None:
    if os.name == "posix":  # Windows cannot open directories, and does not need this
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class BlobStore:
    """Content-addressed files below ``root``. Safe for concurrent use by threads and processes."""

    def __init__(self, root: Path, *, durable: bool = False) -> None:
        self.root = root
        self._durable = durable  # fsync before a blob becomes visible, for stores a database refers to
        self._incoming = root / "incoming"
        self._incoming.mkdir(parents=True, exist_ok=True)
        self.sweep(ABANDONED_SECONDS)

    def sweep(self, seconds: float) -> None:
        """Delete what was being written when some process was killed, longer than ``seconds`` ago.

        Another one may be writing right now. Somebody who knows that there is none can delete everything.
        """
        for leftover in self._incoming.iterdir():
            with contextlib.suppress(OSError):
                # With 0, everything goes, also what seems to come from the future because the clock was set back.
                if seconds <= 0 or time.time() - leftover.stat().st_mtime >= seconds:
                    leftover.unlink()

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

    def writer(self, digest: str, max_bytes: int) -> BlobWriter:
        """For storing bytes that claim to be ``digest``. Use it in a ``with`` block, which cleans up unless committed."""
        partial = self._incoming / secrets.token_hex(16)
        return BlobWriter(self.path(digest), partial, digest, max_bytes, durable=self._durable)

    def put_stream(self, chunks: Iterable[bytes], digest: str, max_bytes: int) -> int:
        with self.writer(digest, max_bytes) as writer:
            for chunk in chunks:
                writer.write(chunk)
            writer.commit()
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
                    digest = f"sha256:{directory.name}{entry.name}"
                    if is_digest(digest):  # file managers leave their own files everywhere
                        yield digest

    def trim(self, max_bytes: int, keep: Collection[str] = ()) -> int:
        """Delete least recently used blobs until, besides those to ``keep``, the others take at most ``max_bytes``.

        Returns how many bytes that freed.
        """
        entries = []
        for digest in self:
            if digest not in keep:
                with contextlib.suppress(FileNotFoundError):
                    info = self.path(digest).stat()
                    entries.append((info.st_mtime_ns, on_disk(info.st_size), digest))
        total, freed = sum(size for _, size, _ in entries), 0
        for _, size, digest in sorted(entries):
            if total - freed <= max_bytes:
                break
            with contextlib.suppress(PermissionError):  # Windows does not delete a file that somebody is reading
                self.delete(digest)
                freed += size
        return freed
