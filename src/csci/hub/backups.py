"""Copies of a whole hub in one file each: made while it runs, checked before they count, and brought back to life.

A backup is a tar archive with the hub's key, its settings, its newest checkpoint, its database and its files. It is only as
good as its last test, so every one is read again as soon as it is written, and compared with what the database in it says.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import sqlite3
import tarfile
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Final

from csci.blobs import BlobStore
from csci.canonical import is_digest
from csci.checkpoint import Checkpoint, CheckpointError
from csci.hub.config import HubConfig
from csci.hub.db import SCHEMA_VERSION, wrong_version
from csci.hub.log import TransparencyLog
from csci.identity import Identity, short_id
from csci.merkle import root_hash
from csci.paths import patiently

KEY: Final = "hub.pem"
SETTINGS: Final = "hub.toml"
DATABASE: Final = "hub.db"
CHECKPOINT: Final = "checkpoint"
STAMP: Final = "last-backup"  # in the hub's directory, touched whenever a backup was made and found to be good

_PARTS: Final = (KEY, SETTINGS, CHECKPOINT, DATABASE)
_CHUNK: Final = 2**20
_NAME: Final = "csci-{hub}-{time}.tar"
_TIME: Final = "%Y-%m-%dT%H%M%SZ"

Progress = Callable[[str], None]


class BackupError(Exception):
    """This is not a backup from which the hub can be restored, or not one that should be."""


@dataclass(frozen=True)
class Contents:
    """What a backup holds."""

    hub: str
    log_size: int
    files: int
    missing: tuple[str, ...]  # public files that the hub itself had lost already


# --- making one -----------------------------------------------------------------------------------------


def make(directory: Path, target: Path, progress: Progress = lambda _: None) -> Contents:
    """Write the hub in ``directory``, which may be running, to the new file ``target``, and read it back.

    Nothing is at ``target`` before it is complete and checked.
    """
    partial = target.with_name(f"{target.name}.partial")
    # The archive contains the hub's private key, so it must not be readable by others for even a moment.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    handle = os.fdopen(os.open(partial, flags, 0o600), "wb")
    try:
        with handle:
            _write(directory, handle, target.parent, progress)
            handle.flush()
            os.fsync(handle.fileno())
        contents = examine(partial, target.parent, progress)
        patiently(lambda: partial.replace(target))
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    if not contents.missing:
        (directory / STAMP).touch()
    return contents


def _write(directory: Path, handle: IO[bytes], workspace: Path, progress: Progress) -> None:
    """Pack a hub that may be running.

    The order matters. The database must not be older than the checkpoint, or the copy would look as if it had been rolled
    back. And files are stored before the database refers to them, so they come after it.
    """

    def private(entry: tarfile.TarInfo) -> tarfile.TarInfo:
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ""
        entry.mode = 0o600
        return entry

    with tarfile.open(fileobj=handle, mode="w") as archive, _scratch(workspace) as scratch:
        for name in (KEY, SETTINGS, CHECKPOINT):
            if name != CHECKPOINT or (directory / name).exists():  # there is none before the first visitor
                archive.add(directory / name, name, filter=private)
        progress("copying the database")
        copy = scratch / DATABASE
        # A plain copy would lack whatever is still in the write-ahead log, which is the newest and most valuable part.
        with (
            contextlib.closing(sqlite3.connect(directory / DATABASE)) as source,
            contextlib.closing(sqlite3.connect(copy)) as destination,
        ):
            source.backup(destination)
        archive.add(copy, DATABASE, filter=private)
        copy.unlink()
        blobs = BlobStore(directory / "blobs")
        for count, digest in enumerate(blobs, 1):
            progress(f"copying file {count}")
            path = blobs.path(digest)
            with contextlib.suppress(FileNotFoundError):  # a rejected upload that was cleaned up just now
                archive.add(path, path.relative_to(directory).as_posix(), filter=private)


@contextlib.contextmanager
def _scratch(workspace: Path) -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix=".csci-backup-", dir=workspace) as scratch:
        yield Path(scratch)


# --- reading one ----------------------------------------------------------------------------------------


def _files(path: Path) -> Iterator[tuple[str, IO[bytes]]]:
    """Every file in an archive, by name. Whatever a hub's backup cannot contain is refused, such as links and odd paths."""
    with tarfile.open(path, mode="r:*") as archive:
        for entry in archive:
            known = entry.name in _PARTS or _digest_of(entry.name) is not None
            stream = archive.extractfile(entry) if known and entry.isreg() else None
            if stream is None:
                raise BackupError(f"{path} is not a backup of a hub: {entry.name[:100]!r} does not belong there")
            with stream:
                yield entry.name, stream


@contextlib.contextmanager
def _reading(path: Path) -> Iterator[None]:
    try:
        yield
    except (tarfile.TarError, EOFError) as exc:
        raise BackupError(f"{path} is not a backup, or not a complete one: {exc}") from exc


def _pieces(stream: IO[bytes]) -> Iterator[bytes]:
    while piece := stream.read(_CHUNK):
        yield piece


def _digest_of(name: str) -> str | None:
    """Which file ``blobs/ab/cdef...`` is."""
    first, _, rest = name.removeprefix("blobs/").partition("/")
    digest = f"sha256:{first}{rest}"
    return digest if name.startswith("blobs/") and len(first) == 2 and is_digest(digest) else None


def examine(path: Path, workspace: Path, progress: Progress = lambda _: None) -> Contents:
    """Read a backup from its first to its last byte, and make sure that a hub can be restored from it."""
    found = set()
    with _scratch(workspace) as scratch, _reading(path):
        for count, (name, stream) in enumerate(_files(path), 1):
            progress(f"checking file {count}")
            digest, hasher = _digest_of(name), hashlib.sha256()
            if digest is None:
                with (scratch / name).open("wb") as copy:
                    copy.writelines(_pieces(stream))
                continue
            for piece in _pieces(stream):
                hasher.update(piece)
            if "sha256:" + hasher.hexdigest() != digest:
                raise BackupError(f"{digest} is damaged in {path}")
            found.add(digest)
        return _check(path, scratch, found)


def _check(path: Path, parts: Path, files: set[str]) -> Contents:
    for name in (KEY, SETTINGS, DATABASE):
        if not (parts / name).is_file():
            raise BackupError(f"{path} has no {name}")
    HubConfig.load(parts / SETTINGS)
    hub = Identity.load(parts / KEY).id
    with contextlib.closing(sqlite3.connect(parts / DATABASE, isolation_level=None)) as database:
        database.row_factory = sqlite3.Row
        answer = [row[0] for row in database.execute("PRAGMA quick_check(3)")]
        if answer != ["ok"]:
            raise BackupError(f"the database in {path} is damaged: {'; '.join(answer)}")
        version = database.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise BackupError(wrong_version(path, version))
        size = TransparencyLog.size(database)
        if (parts / CHECKPOINT).exists():
            check_not_older(database, (parts / CHECKPOINT).read_bytes(), hub, path)
        public = {row[0] for row in database.execute("SELECT digest FROM public_blobs")}
    return Contents(hub, size, len(files), tuple(sorted(public - files)))


def check_not_older(database: sqlite3.Connection, note: bytes, hub: str, path: Path) -> Checkpoint:
    """Make sure that the log in ``database`` begins with everything that the checkpoint ``note`` commits the hub to."""
    try:
        seen = Checkpoint.verify(note, hub)
    except CheckpointError as exc:
        raise BackupError(f"that is no checkpoint of the hub in {path}: {exc}") from exc
    size = TransparencyLog.size(database)
    if seen.size > size:
        raise BackupError(
            f"others have seen a signed log of this hub with {seen.size:,} entries, and {path} has only {size:,}. Every "
            "volunteer would take the hub for one that hides something, and refuse it. Look for a newer backup. If there is "
            "none, start a new hub and submit your graphs again; exported results stay valid"
        )
    if root_hash(seen.size, TransparencyLog._reader(database)) != seen.root:
        raise BackupError(f"the log in {path} is not the one that this hub has signed")
    return seen


# --- restoring ------------------------------------------------------------------------------------------


def restore(path: Path, directory: Path, seen: bytes | None = None, progress: Progress = lambda _: None) -> Contents:
    """Make a hub out of a backup, in a ``directory`` that is new or empty. It is there completely, or not at all.

    ``seen`` is the newest checkpoint of the hub that anybody could find. If the backup is older than that, it is refused.
    """
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        raise BackupError(f"{directory} is not empty")
    directory.parent.mkdir(parents=True, exist_ok=True)
    contents = examine(path, directory.parent, progress)
    with _scratch(directory.parent) as scratch, _reading(path):
        whole = scratch / "hub"
        whole.mkdir(mode=0o700)
        blobs = BlobStore(whole / "blobs", durable=True)
        for count, (name, stream) in enumerate(_files(path), 1):
            progress(f"restoring file {count}")
            digest = _digest_of(name)
            if digest is not None:
                blobs.put_stream(_pieces(stream), digest, 2**62)
                continue
            with os.fdopen(
                os.open(whole / name, os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600), "wb"
            ) as file:
                file.writelines(_pieces(stream))
                file.flush()
                os.fsync(file.fileno())
        if seen is not None:
            _remember(whole, seen, contents.hub, path)
        if directory.exists():
            directory.rmdir()
        patiently(lambda: whole.rename(directory))
    return contents


def _remember(whole: Path, seen: bytes, hub: str, path: Path) -> None:
    """Keep the newer of two checkpoints, which also keeps the hub from ever starting with something older."""
    with contextlib.closing(sqlite3.connect(whole / DATABASE)) as database:
        database.row_factory = sqlite3.Row
        newest = check_not_older(database, seen, hub, path)
    with contextlib.suppress(FileNotFoundError):
        if Checkpoint.verify((whole / CHECKPOINT).read_bytes(), hub).size >= newest.size:
            return
    (whole / CHECKPOINT).write_bytes(seen)


# --- keeping several ------------------------------------------------------------------------------------


def name_for(directory: Path, now: float) -> str:
    """What to call a backup of the hub in ``directory``. Other hubs may have theirs in the same place."""
    hub = short_id(Identity.load(directory / KEY).id)
    return _NAME.format(hub=hub, time=datetime.fromtimestamp(now, UTC).strftime(_TIME))


def existing(directory: Path, place: Path) -> list[tuple[float, Path]]:
    """The backups of this hub in ``place`` that :func:`name_for` has named, the newest first, with their times."""
    hub = short_id(Identity.load(directory / KEY).id)
    pattern = re.compile(re.escape(_NAME.format(hub=hub, time="@")).replace("@", r"(\d{4}-\d\d-\d\dT\d{6}Z)"))
    found = []
    for path in place.iterdir():
        if (match := pattern.fullmatch(path.name)) is not None:
            with contextlib.suppress(ValueError):  # the 31st of February
                made_at = datetime.strptime(match[1], _TIME).replace(tzinfo=UTC)
                found.append((made_at.timestamp(), path))
    return sorted(found, reverse=True)


def rotate(directory: Path, place: Path, keep: int) -> list[Path]:
    """Delete all but the newest ``keep`` backups of this hub, and say which."""
    surplus = [path for _, path in existing(directory, place)[keep:]]
    for path in surplus:
        path.unlink()
    return surplus
