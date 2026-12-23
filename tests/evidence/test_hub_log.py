"""The hub's own copy of the log: what it signs, what it must never sign, and what happens under load."""

from __future__ import annotations

import shutil
import sqlite3
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from csci import merkle
from csci.checkpoint import Checkpoint, retracted_digest
from csci.evidence import AuditEntry, RetractEntry, leaf_data
from csci.hub.core import Hub
from csci.hub.db import Database
from csci.hub.log import LogRolledBack, TransparencyLog
from tests.evidence.forge import HUB, OTHER_HUB, Forge
from tests.hub.world import World, simple_graph
from tests.test_merkle import naive_root


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "hub.db", durable=False)
    yield database
    database.close()


@pytest.fixture
def log(db: Database, tmp_path: Path) -> TransparencyLog:
    return TransparencyLog(db, HUB, tmp_path / "checkpoint")


def add(db: Database, log: TransparencyLog, count: int) -> None:
    for _ in range(count):
        with db.write() as tx:
            size = log.size(tx)
            log.append(tx, AuditEntry(index=0, audited_at=size))


# --- what it says -------------------------------------------------------------------------------------------


def test_it_is_the_tree_it_claims_to_be(db: Database, log: TransparencyLog) -> None:
    leaves = [leaf_data(AuditEntry(index=0, audited_at=index)) for index in range(33)]
    for size in range(34):
        with db.read() as tx:
            root = merkle.root_hash(size, log._reader(tx))
            assert root == naive_root(leaves[:size])
            view = log.view(tx, size)
            assert view is not None and view.root == "sha256:" + root.hex()
            assert log.view(tx, size + 1) is None
            assert log.leaf_hashes(tx, size) == b"".join(map(merkle.leaf_hash, leaves[:size]))
            for index in range(size):
                proof = log.inclusion_proof(tx, index, size)
                assert merkle.verify_inclusion(index, size, merkle.leaf_hash(leaves[index]), proof, root)
            for older in range(size + 1):
                old_root, proof = naive_root(leaves[:older]), log.consistency_proof(tx, older, size)
                assert merkle.verify_consistency(older, size, old_root, root, proof)
            with pytest.raises(ValueError, match="fewer than"):
                log.inclusion_proof(tx, 0, size + 1)
            with pytest.raises(ValueError, match="fewer than"):
                log.consistency_proof(tx, 1, size + 1)
        add(db, log, 1)


def test_entries_come_back_as_they_were_hashed(db: Database, log: TransparencyLog) -> None:
    entry = RetractEntry(index=7, outcome=None, reason="Überprüfung ergab: falsch \N{SNOWMAN}", retracted_at=1)
    with db.write() as tx:
        assert log.append(tx, entry) == 0
        assert log.entry(tx, 0) == entry
        assert log.entry(tx, 1) is None
        assert log.leaf_hashes(tx, 1) == merkle.leaf_hash(leaf_data(entry))


def test_a_change_that_fails_leaves_no_trace_in_the_log(db: Database, log: TransparencyLog) -> None:
    add(db, log, 5)
    before = log.publish()
    with pytest.raises(RuntimeError, match="something else went wrong"), db.write() as tx:
        log.append(tx, RetractEntry(index=0, outcome=None, reason="x", retracted_at=1))
        raise RuntimeError("something else went wrong")
    assert log.publish() == before


@pytest.mark.skipif(
    sys.platform == "win32", reason="cannot replace a file that is being read; hubs run on Linux and macOS"
)
def test_readers_never_see_two_different_logs(db: Database, log: TransparencyLog, tmp_path: Path) -> None:
    """One thread appends and retracts while others keep asking. They hold every answer against the ones before."""
    readers, finished = 3, []
    problems: list[BaseException] = []

    def write() -> None:
        number = 0
        while len(finished) < readers and number < 2000:
            with db.write() as tx:
                size = log.size(tx)
                log.append(tx, AuditEntry(index=0, audited_at=size))
                if number % 5 == 0:
                    log.append(tx, RetractEntry(index=size, outcome=None, reason="x", retracted_at=number))
            number += 1

    def look(before: Checkpoint) -> Checkpoint:
        current = Checkpoint.verify(log.publish(), HUB.id)
        on_disk = Checkpoint.verify((tmp_path / "checkpoint").read_bytes(), HUB.id)
        assert on_disk.size >= current.size >= before.size, "nobody gets to see what the hub could still forget"
        with db.read() as tx:
            entries = [log.entry(tx, index) for index in range(current.size)]
            proof = log.consistency_proof(tx, before.size, current.size)
        assert naive_root([leaf_data(entry) for entry in entries if entry is not None]) == current.root
        gone = [entry.index for entry in entries if isinstance(entry, RetractEntry)]
        assert retracted_digest(gone) == current.retracted
        assert merkle.verify_consistency(before.size, current.size, before.root, current.root, proof)
        return current

    def read() -> None:
        try:
            seen = Checkpoint(HUB.id, 0, merkle.EMPTY_ROOT)
            for _ in range(8):
                seen = look(seen)
        except BaseException as exc:
            problems.append(exc)
        finally:
            finished.append(True)

    threads = [threading.Thread(target=target) for target in (write, *[read] * readers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not problems


def test_the_file_never_goes_back(
    db: Database, log: TransparencyLog, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow answer to one visitor must not replace what another one has been told in the meantime."""
    add(db, log, 1)
    make, asked = log.checkpoint, threading.Event()

    def slowly_at_first(tx: sqlite3.Connection) -> str:
        note = make(tx)
        if not asked.is_set():
            asked.set()
            time.sleep(0.2)
        return note

    monkeypatch.setattr(log, "checkpoint", slowly_at_first)
    visitor = threading.Thread(target=log.publish)
    visitor.start()
    assert asked.wait(10)
    add(db, log, 1)
    newest = log.publish()
    visitor.join()
    assert (tmp_path / "checkpoint").read_bytes() == newest.encode()


# --- what it must not forget ----------------------------------------------------------------------------------


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path / "hub", audit_rate=0)


def grow(world: World, name: str) -> None:
    world.submit(simple_graph(name=name))
    world.hub.log.publish()


def backup(world: World) -> Path:
    """A copy of the database alone, as a careless script would make it."""
    copy = world.root.parent / "backup.db"
    world.hub.close()
    shutil.copy(world.root / "hub.db", copy)
    world.hub = world.open()
    return copy


def restore(world: World, copy: Path) -> None:
    world.hub.close()
    for file in world.root.glob("hub.db*"):
        file.unlink()
    shutil.copy(copy, world.root / "hub.db")


def test_an_old_database_is_refused(world: World) -> None:
    grow(world, "first")
    copy = backup(world)
    grow(world, "second")
    restore(world, copy)
    with pytest.raises(LogRolledBack, match="a signed log of 2 entries, but this database holds 1"):
        world.open()


def test_an_old_database_that_went_its_own_way_is_refused(world: World) -> None:
    grow(world, "first")
    copy = backup(world)
    grow(world, "second")
    newest = (world.root / "checkpoint").read_bytes()
    restore(world, copy)
    (world.root / "checkpoint").unlink()
    world.hub = world.open()
    grow(world, "another-second")
    grow(world, "third")
    world.hub.close()
    (world.root / "checkpoint").write_bytes(newest)
    with pytest.raises(LogRolledBack, match="signed log of 2 entries, but this database does not begin with those"):
        world.open()


def test_the_newest_database_is_accepted(world: World) -> None:
    grow(world, "first")
    copy = backup(world)
    restore(world, copy)
    world.hub = world.open()
    with world.hub.db.write() as tx:  # not published yet when the hub stops
        world.hub.log.append(tx, AuditEntry(index=0, audited_at=1))
    world.restart()
    with world.hub.db.read() as tx:
        assert world.hub.log.size(tx) == 2


@pytest.mark.parametrize("content", [b"", b"\xff\xfe", b"nonsense", Forge(OTHER_HUB).checkpoint().encode()])
def test_a_damaged_checkpoint_file_is_explained(world: World, content: bytes) -> None:
    grow(world, "first")
    world.hub.close()
    (world.root / "checkpoint").write_bytes(content)
    with pytest.raises(LogRolledBack, match="is damaged or belongs to another hub") as caught:
        world.open()
    assert str(caught.value).isprintable()


def test_nothing_is_shown_that_could_not_be_written_down(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    grow(world, "first")
    before = (world.root / "checkpoint").read_bytes()
    world.submit(simple_graph(name="second"))
    monkeypatch.setattr("os.fsync", lambda _: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(OSError, match="No space left"):
        world.hub.log.publish()
    assert (world.root / "checkpoint").read_bytes() == before


def test_a_new_hub_has_nothing_to_remember(tmp_path: Path) -> None:
    Hub.create(tmp_path / "new", "New")
    world = World(tmp_path / "new")
    note = Checkpoint.verify(world.hub.log.publish(), world.hub.id)
    assert (note.size, note.root) == (0, merkle.EMPTY_ROOT)
    world.restart()
