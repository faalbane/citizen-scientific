from __future__ import annotations

import threading
from pathlib import Path

import pytest

from csci.hub.db import Database


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(tmp_path / "hub.db", durable=False)


def remember(db: Database, key: str) -> None:
    with db.write() as tx:
        tx.execute("INSERT INTO meta (key, value) VALUES (?, 'x')", (key,))


def count(db: Database) -> int:
    with db.read() as tx:
        return int(tx.execute("SELECT count(*) FROM meta").fetchone()[0])


def test_a_reader_sees_one_moment_however_deeply_it_reads(db: Database) -> None:
    with db.read() as outer:
        assert outer.execute("SELECT count(*) FROM meta").fetchone()[0] == 0
        remember(db, "a")
        with db.read() as inner:
            assert inner is outer
        assert count(db) == 0
    assert count(db) == 1


def test_connections_are_shared_and_not_collected(db: Database) -> None:
    """A thread that ends must not leave a connection behind, or a busy hub runs out of file descriptors."""
    for _ in range(50):
        thread = threading.Thread(target=count, args=(db,))
        thread.start()
        thread.join()
    assert len(db._idle) == 1
    together = threading.Barrier(5)

    def read_with_others() -> None:
        with db.read():
            together.wait(30)

    crowd = [threading.Thread(target=read_with_others) for _ in range(5)]
    for thread in crowd:
        thread.start()
    for thread in crowd:
        thread.join()
    assert len(db._idle) == 5


def test_a_reader_that_fails_gives_its_connection_back(db: Database) -> None:
    with pytest.raises(ZeroDivisionError), db.read():
        _ = 1 / 0
    remember(db, "a")
    assert (count(db), len(db._idle)) == (1, 1)


def test_a_change_is_complete_or_did_not_happen(db: Database) -> None:
    def fail_halfway() -> None:
        with db.write() as tx:
            tx.execute("INSERT INTO meta (key, value) VALUES ('a', 'x')")
            with db.write() as same:
                assert same is tx
                raise ZeroDivisionError

    with pytest.raises(ZeroDivisionError):
        fail_halfway()
    assert count(db) == 0
    remember(db, "a")
    assert count(db) == 1


def test_a_database_of_another_version_is_refused(db: Database, tmp_path: Path) -> None:
    with db.write() as tx:
        tx.execute("PRAGMA user_version = 99")
    db.close()
    with pytest.raises(RuntimeError, match=r"version 99, this csci needs \d+\. A newer csci has"):
        Database(tmp_path / "hub.db")
