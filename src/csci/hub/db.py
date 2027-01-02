"""SQLite storage for the hub.

One file, one writer at a time, readers that never block it. Everything the hub knows lives here, so killing the process
at any instant loses nothing: a change is either committed in full, together with its log entry, or did not happen.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Final

# Another number for every change of what follows that reaches anybody's hub. See csci.hub.migrations.
SCHEMA_VERSION: Final = 2

_SCHEMA: Final = """
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- Volunteers. A key pair is the whole account.
CREATE TABLE workers (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    platform      TEXT NOT NULL,          -- coarse, e.g. linux-x86_64
    status        TEXT NOT NULL,          -- active | suspended
    status_reason TEXT,
    suspended_at  REAL,
    proven_wrong  INTEGER NOT NULL DEFAULT 0,  -- suspended because the referee caught a shared lie
    approved      INTEGER NOT NULL DEFAULT 0,  -- vouched for by the operator
    network       TEXT NOT NULL,          -- keyed hash of the address prefix; the address itself is never stored
    memory_bytes  INTEGER NOT NULL DEFAULT 0,
    accepted      INTEGER NOT NULL DEFAULT 0,
    rejected      INTEGER NOT NULL DEFAULT 0,
    streak        INTEGER NOT NULL DEFAULT 0,  -- accepted since the last rejection: the basis of trust
    overruled_at  REAL,                   -- when the referee last contradicted this volunteer
    errors        INTEGER NOT NULL DEFAULT 0,  -- consecutive failures of this computer to run a task
    returned      INTEGER NOT NULL DEFAULT 0,  -- tasks given back or let go of, less the results handed in since
    paused_until  REAL NOT NULL DEFAULT 0,
    megafuel      INTEGER NOT NULL DEFAULT 0,  -- verified compute, in millions of instructions
    created_at    REAL NOT NULL,
    seen_at       REAL NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX workers_overruled ON workers (overruled_at) WHERE overruled_at IS NOT NULL;

-- Keys allowed to submit computations, and requests already served.
CREATE TABLE submitters (
    id         TEXT PRIMARY KEY,
    note       TEXT NOT NULL,
    created_at REAL NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE nonces (
    identity   TEXT NOT NULL,
    nonce      TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (identity, nonce)
) STRICT, WITHOUT ROWID;
CREATE INDEX nonces_by_expiry ON nonces (expires_at);

-- Computations.
CREATE TABLE runs (
    id          TEXT PRIMARY KEY,
    seq         INTEGER NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    title       TEXT NOT NULL,
    manifest    TEXT NOT NULL,            -- blob digest of the canonical manifest
    submitter   TEXT NOT NULL,
    state       TEXT NOT NULL,            -- running | succeeded | failed | cancelled | retracted
    detail      TEXT,
    log_index   INTEGER NOT NULL,
    total       INTEGER NOT NULL,
    created_at  REAL NOT NULL,
    finished_at REAL
) STRICT, WITHOUT ROWID;

CREATE TABLE nodes (
    run     TEXT NOT NULL REFERENCES runs (id),
    seq     INTEGER NOT NULL,             -- position in topological order
    id      TEXT NOT NULL,
    spec    TEXT NOT NULL,                -- canonical node
    height  INTEGER NOT NULL,             -- tasks on the longest path to an end of the graph
    waiting INTEGER NOT NULL,             -- upstream nodes not done yet
    state   TEXT NOT NULL,                -- waiting | scheduled | done | failed | skipped | cancelled
    detail  TEXT,
    job     INTEGER REFERENCES jobs (id),
    PRIMARY KEY (run, seq)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX nodes_by_id ON nodes (run, id);
CREATE INDEX nodes_by_job ON nodes (job) WHERE job IS NOT NULL;
CREATE INDEX nodes_by_state ON nodes (run, state);
CREATE INDEX nodes_ready ON nodes (run, seq) WHERE state = 'waiting' AND waiting = 0;

CREATE TABLE edges (
    run    TEXT NOT NULL,
    parent INTEGER NOT NULL,
    child  INTEGER NOT NULL,
    PRIMARY KEY (run, parent, child)
) STRICT, WITHOUT ROWID;
CREATE INDEX edges_by_child ON edges (run, child);

-- Work. One job is one unit under one verification policy, shared by every run that needs it.
CREATE TABLE jobs (
    id            INTEGER PRIMARY KEY,
    run           TEXT NOT NULL,          -- a run that needs it, for sharing volunteers fairly between runs
    unit_key      TEXT NOT NULL,
    core_key      TEXT NOT NULL,
    policy_key    TEXT NOT NULL,
    unit          TEXT NOT NULL,
    policy        TEXT NOT NULL,
    mode          TEXT NOT NULL,          -- quorum | certificate
    memory_bytes  INTEGER NOT NULL,
    height        INTEGER NOT NULL,
    state         TEXT NOT NULL,          -- open | review | accepted | failed | cancelled
    detail        TEXT,
    wanted        INTEGER NOT NULL,       -- leases that should be handed out now
    review        TEXT,                   -- what the referee should do: check | audit | dispute | operator
    outcome       TEXT,
    receipt       INTEGER,                -- log index of the acceptance
    audited       INTEGER NOT NULL DEFAULT 0,
    referee_errors INTEGER NOT NULL DEFAULT 0,  -- times this machine itself could not run it
    created_at    REAL NOT NULL,
    changed_at    REAL NOT NULL,
    UNIQUE (unit_key, policy_key)
) STRICT;
-- Two of these include the memory a task needs, so that skipping thousands that are too big for a volunteer is cheap.
CREATE INDEX jobs_to_lease ON jobs (run, height DESC, id, memory_bytes) WHERE state = 'open' AND wanted > 0;
CREATE INDEX jobs_in_progress ON jobs (height DESC, id) WHERE state = 'open' AND wanted = 0;
CREATE INDEX jobs_undecided ON jobs (state, id, memory_bytes) WHERE state IN ('open', 'review');
CREATE INDEX jobs_by_state ON jobs (state, changed_at);
CREATE INDEX jobs_by_core ON jobs (core_key, policy_key);

CREATE TABLE leases (
    id         TEXT PRIMARY KEY,
    job        INTEGER NOT NULL REFERENCES jobs (id),
    worker     TEXT NOT NULL REFERENCES workers (id),
    network    TEXT NOT NULL,
    state      TEXT NOT NULL,             -- active | expired | voted | declined | error | revoked
    detail     TEXT,
    pool       INTEGER NOT NULL,          -- how many tasks this one was drawn from
    lapsed     INTEGER NOT NULL DEFAULT 0,  -- expired once, even if it came back to life
    issued_at  REAL NOT NULL,
    expires_at REAL NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX leases_by_job ON leases (job, worker);
CREATE INDEX leases_active ON leases (expires_at) WHERE state = 'active';
CREATE INDEX leases_failed ON leases (issued_at) WHERE state = 'error';
CREATE INDEX leases_by_worker ON leases (worker, state);

CREATE TABLE uploads (
    lease  TEXT NOT NULL,                 -- may be gone already, if the task was given back
    digest TEXT NOT NULL,
    size   INTEGER NOT NULL,
    worker TEXT NOT NULL,
    PRIMARY KEY (lease, digest)
) STRICT, WITHOUT ROWID;
CREATE INDEX uploads_by_digest ON uploads (digest);
CREATE INDEX uploads_by_worker ON uploads (worker);

-- Files that scientists sent ahead of a graph. Whoever names a file they did not send, and that is not public, is told that
-- it is missing even if it is here. Otherwise a graph could be used to find out and publish somebody's undecided result.
CREATE TABLE supplies (
    digest    TEXT NOT NULL,
    submitter TEXT NOT NULL,
    PRIMARY KEY (digest, submitter)
) STRICT, WITHOUT ROWID;

CREATE TABLE votes (
    id          INTEGER PRIMARY KEY,
    job         INTEGER NOT NULL REFERENCES jobs (id),
    worker      TEXT NOT NULL,
    network     TEXT NOT NULL,
    lease       TEXT NOT NULL,
    outcome_key TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    vote        TEXT NOT NULL,            -- the signed vote, canonical
    verdict     TEXT NOT NULL,            -- pending | refuted | accepted | rejected | void
    lapsed      INTEGER NOT NULL,         -- cast under a lease that had expired at some time
    pool        INTEGER NOT NULL,         -- how many tasks this one was drawn from
    checked     INTEGER NOT NULL DEFAULT 0,  -- certificate claims: passed the checker
    received_at REAL NOT NULL,
    UNIQUE (job, worker)
) STRICT;
CREATE INDEX votes_by_worker ON votes (worker, verdict);

-- Re-executions the referee still owes. Accepted jobs are audited in the background, never in the way.
CREATE TABLE audits (
    job        INTEGER PRIMARY KEY REFERENCES jobs (id),
    priority   REAL NOT NULL,             -- 1 or more: owed, never dropped
    not_before REAL NOT NULL
) STRICT;
CREATE INDEX audits_by_priority ON audits (priority DESC, not_before);
CREATE INDEX audits_by_age ON audits (not_before);

-- What may be downloaded. Everything else in the blob store is somebody's undecided claim.
CREATE TABLE public_blobs (
    digest TEXT PRIMARY KEY,
    size   INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- The transparency log.
CREATE TABLE log (
    idx   INTEGER PRIMARY KEY,
    kind  TEXT NOT NULL,
    entry TEXT NOT NULL                   -- canonical entry
) STRICT;
CREATE INDEX log_by_kind ON log (kind, idx);

CREATE TABLE log_hashes (
    level INTEGER NOT NULL,
    idx   INTEGER NOT NULL,
    hash  BLOB NOT NULL,
    PRIMARY KEY (level, idx)
) STRICT, WITHOUT ROWID;

CREATE TABLE retracted (
    idx INTEGER PRIMARY KEY               -- log index of a receipt that no longer stands
) STRICT;
"""


class Database:
    """Connections to one hub database."""

    def __init__(self, path: Path, *, durable: bool = True) -> None:
        self._path = path
        self._durable = durable
        self._lock = threading.RLock()
        self._local = threading.local()
        self._idle: list[sqlite3.Connection] = []  # for reading, while nobody does
        self._writer = self._connect()
        self._depth = 0
        # Told after every change how many seconds it waited for others, and how many it kept others waiting.
        self.on_write: Callable[[float, float], None] = lambda waited, held: None
        try:
            self._writer.execute("PRAGMA journal_mode = WAL")
            self._create_or_check_schema()
        except BaseException:
            self.close()
            raise

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=30, isolation_level=None, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        # FULL: a signed checkpoint must never be served and then forgotten in a power cut. Volunteers would rightly
        # take the shorter log for rewritten history.
        connection.execute(f"PRAGMA synchronous = {'FULL' if self._durable else 'OFF'}")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _create_or_check_schema(self) -> None:
        with self.write() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in _SCHEMA.split(";\n"):
                    if statement.strip():
                        db.execute(statement)
                db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                raise RuntimeError(wrong_version(self._path, version))

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """An exclusive transaction: committed when the block ends, rolled back if it raises. May be nested."""
        asked = time.perf_counter()
        with self._lock:
            if self._depth:
                yield self._writer
                return
            self._writer.execute("BEGIN IMMEDIATE")
            self._depth, began = 1, time.perf_counter()
            try:
                yield self._writer
            except BaseException:
                self._writer.execute("ROLLBACK")
                raise
            else:
                self._writer.execute("COMMIT")
            finally:
                self._depth = 0
                self.on_write(began - asked, time.perf_counter() - began)

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """A consistent snapshot that does not wait for writers. May be nested."""
        outer: sqlite3.Connection | None = getattr(self._local, "reading", None)
        if outer is not None:
            yield outer
            return
        try:
            connection = self._idle.pop()
        except IndexError:
            connection = self._connect()
            connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")
        self._local.reading = connection
        try:
            yield connection
        finally:
            self._local.reading = None
            connection.execute("COMMIT")
            self._idle.append(connection)

    def close(self) -> None:
        with self._lock:
            for connection in [*self._idle, self._writer]:
                connection.close()
            self._idle.clear()


def wrong_version(path: Path, found: int) -> str:
    """Why this csci does not open a database, and what to do about it."""
    what = f"{path} has schema version {found}, this csci needs {SCHEMA_VERSION}"
    if found > SCHEMA_VERSION:
        return f"{what}. A newer csci has served this hub: use that one, or restore a backup from before the upgrade"
    return f"{what}. Stop the hub and bring it up to date: csci hub upgrade {path.parent}"


def row_or_none(cursor: sqlite3.Cursor) -> sqlite3.Row | None:
    row: Any = cursor.fetchone()
    return row if isinstance(row, sqlite3.Row) else None
