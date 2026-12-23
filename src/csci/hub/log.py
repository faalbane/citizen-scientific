"""The hub's append-only transparency log.

Entries are appended inside the same transaction as the change they describe, so the log can neither lag behind nor run
ahead of what the hub believes. The signed checkpoint is served only after that transaction is on disk.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

from csci import merkle
from csci.canonical import canonical_json, parse_json
from csci.checkpoint import Checkpoint, CheckpointError, retracted_digest
from csci.evidence import (
    EMPTY_VIEW,
    AcceptEntry,
    AuditEntry,
    LogView,
    RetractEntry,
    RunEntry,
    leaf_data,
    parse_log_entry,
)
from csci.hub.db import Database, row_or_none
from csci.identity import Identity
from csci.paths import patiently

Entry = RunEntry | AcceptEntry | AuditEntry | RetractEntry


class LogRolledBack(Exception):
    """The database holds an older log than one this hub has already signed."""


class TransparencyLog:
    def __init__(self, db: Database, hub: Identity, checkpoint_file: Path) -> None:
        self._db = db
        self._hub = hub
        self._file = checkpoint_file
        self._publishing = threading.Lock()
        self._check_not_rolled_back()

    # --- reading ---------------------------------------------------------------------------------------

    @staticmethod
    def _reader(tx: sqlite3.Connection) -> merkle.HashReader:
        def read(level: int, index: int) -> bytes:
            row = tx.execute("SELECT hash FROM log_hashes WHERE level = ? AND idx = ?", (level, index)).fetchone()
            return bytes(row["hash"])

        return read

    @staticmethod
    def size(tx: sqlite3.Connection) -> int:
        return int(tx.execute("SELECT coalesce(max(idx) + 1, 0) FROM log").fetchone()[0])

    def view(self, tx: sqlite3.Connection, size: int) -> LogView | None:
        """The log's state when it had ``size`` entries, or None if it is not that long."""
        if size == 0:
            return EMPTY_VIEW
        if size > self.size(tx):
            return None
        return LogView(size=size, root="sha256:" + merkle.root_hash(size, self._reader(tx)).hex())

    def entry(self, tx: sqlite3.Connection, index: int) -> Entry | None:
        row = row_or_none(tx.execute("SELECT entry FROM log WHERE idx = ?", (index,)))
        return None if row is None else parse_log_entry(parse_json(row["entry"]))

    def leaf_hashes(self, tx: sqlite3.Connection, size: int) -> bytes:
        rows = tx.execute("SELECT hash FROM log_hashes WHERE level = 0 AND idx < ? ORDER BY idx", (size,))
        return b"".join(row["hash"] for row in rows)

    def retracted(self, tx: sqlite3.Connection) -> list[int]:
        return [row["idx"] for row in tx.execute("SELECT idx FROM retracted ORDER BY idx")]

    def checkpoint(self, tx: sqlite3.Connection) -> str:
        """A signed commitment to the current log. Deterministic, so it does not matter how often it is made."""
        size = self.size(tx)
        root = merkle.root_hash(size, self._reader(tx))
        return Checkpoint(self._hub.id, size, root, retracted_digest(self.retracted(tx))).sign(self._hub)

    def inclusion_proof(self, tx: sqlite3.Connection, index: int, size: int) -> list[bytes]:
        if size > self.size(tx):
            raise ValueError(f"the log has fewer than {size} entries")
        return merkle.inclusion_proof(index, size, self._reader(tx))

    def consistency_proof(self, tx: sqlite3.Connection, first: int, second: int) -> list[bytes]:
        if second > self.size(tx):
            raise ValueError(f"the log has fewer than {second} entries")
        return merkle.consistency_proof(first, second, self._reader(tx))

    # --- writing ---------------------------------------------------------------------------------------

    def append(self, tx: sqlite3.Connection, entry: Entry) -> int:
        """Add ``entry`` as part of the caller's transaction and return its index."""
        index = self.size(tx)
        tx.execute(
            "INSERT INTO log (idx, kind, entry) VALUES (?, ?, ?)",
            (index, entry.kind, canonical_json(entry.to_wire()).decode("utf-8")),
        )
        tx.executemany(
            "INSERT INTO log_hashes (level, idx, hash) VALUES (?, ?, ?)",
            merkle.stored_hashes_for_append(index, merkle.leaf_hash(leaf_data(entry)), self._reader(tx)),
        )
        if isinstance(entry, RetractEntry):
            tx.execute("INSERT INTO retracted (idx) VALUES (?)", (entry.index,))
        return index

    # --- rollback protection ---------------------------------------------------------------------------

    def publish(self) -> str:
        """The current checkpoint, remembered outside the database before anybody gets to see it."""
        with self._publishing:
            with self._db.read() as tx:
                note = self.checkpoint(tx)
            data = note.encode("utf-8")
            try:
                if self._file.read_bytes() == data:
                    return note
            except FileNotFoundError:
                pass
            partial = self._file.with_suffix(".partial")
            with partial.open("wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            patiently(lambda: partial.replace(self._file))
            return note

    def _check_not_rolled_back(self) -> None:
        try:
            seen = Checkpoint.verify(self._file.read_bytes(), self._hub.id)
        except FileNotFoundError:
            return
        except CheckpointError as exc:
            raise LogRolledBack(
                f"{self._file} is damaged or belongs to another hub ({exc}). It tells this hub how much of its log others "
                "have seen, so that it never continues from an old backup. Restore it. Delete it only if you are certain "
                "that the database is the newest there is."
            ) from exc
        with self._db.read() as tx:
            size = self.size(tx)
            if seen.size <= size and merkle.root_hash(seen.size, self._reader(tx)) == seen.root:
                return
        found = f"holds {size}" if size < seen.size else "does not begin with those"
        raise LogRolledBack(
            f"volunteers have seen a signed log of {seen.size} entries, but this database {found}. "
            "It looks like an old backup. Restore a newer one: continuing would look exactly like tampering, and "
            "every volunteer's harness would refuse this hub. If the newer data is gone for good, create a new hub "
            "with `csci hub init` and submit your graphs again."
        )
