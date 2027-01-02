"""A hub that an older csci has left in the middle of its work goes on with this one."""

from __future__ import annotations

import contextlib
import json
import shutil
import sqlite3
from collections import namedtuple
from collections.abc import Iterator
from pathlib import Path

import pytest

from csci.checkpoint import Checkpoint
from csci.hub import migrations
from csci.hub.core import Conflict, Hub
from csci.hub.db import SCHEMA_VERSION, Database
from csci.hub.migrations import Schema, UpgradeError, adopt
from csci.merkle import verify_consistency
from csci.protocol import LeaseGrant
from tests.hub.old_hubs import ESTABLISHED, LIARS, OLD_HUBS, unpack
from tests.hub.world import World

OLD_VERSIONS = sorted(int(path.name.removeprefix("schema-").removesuffix(".tar.gz")) for path in OLD_HUBS.iterdir())


@pytest.fixture(params=OLD_VERSIONS, ids=lambda version: f"version-{version}")
def old(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    """The directory of a hub that was last served by an older csci."""
    unpack(request.param, tmp_path / "hub")
    return tmp_path / "hub"


@contextlib.contextmanager
def database(path: Path) -> Iterator[sqlite3.Connection]:
    with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as connection:
        connection.row_factory = sqlite3.Row
        yield connection


def contents(path: Path) -> dict[str, list[dict[str, object]]]:
    with database(path) as tx:
        return {name: [dict(row) for row in tx.execute(f"SELECT * FROM {name}")] for name in Schema.of(tx).tables}


def test_every_version_since_the_first_has_left_a_hub() -> None:
    """If this fails, somebody gave the schema a new number without freezing the version before: see CONTRIBUTING.md."""
    assert list(range(1, SCHEMA_VERSION)) == OLD_VERSIONS
    assert sorted(migrations.STEPS) == list(range(2, SCHEMA_VERSION + 1))


def test_an_old_database_ends_up_like_a_new_one(old: Path, tmp_path: Path) -> None:
    """If this fails after a merge: a change of the schema is missing in csci.hub.migrations, and the message says which."""
    migrations.upgrade(old)
    with database(old / "hub.db") as tx:
        assert Schema.of(tx).differences(Schema.at(SCHEMA_VERSION, tmp_path)) == []
        assert tx.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert tx.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert tx.execute("PRAGMA foreign_key_check").fetchall() == []


def test_nothing_is_lost(old: Path) -> None:
    before = contents(old / "hub.db")
    copy = migrations.upgrade(old)
    assert copy is not None
    after = contents(old / "hub.db")
    assert contents(copy) == before, "and the copy is what it was"
    for name, rows in before.items():
        if name in after:
            kept = [{column: row[column] for column in row if column in after[name][0]} for row in rows]
            assert [{column: row[column] for column in kept[0]} for row in after[name]] == kept, name


def test_the_computation_goes_on_as_if_nothing_had_happened(old: Path) -> None:
    """A result that was computed meanwhile arrives, the others finish the rest, and the log continues where it was."""
    seen = (old / "checkpoint").read_bytes()
    migrations.upgrade(old)
    world = World(old, seed=1, audit_rate=0.05)
    world.hub.wake_up()
    for name in ESTABLISHED:
        world.join(name)
    assert world.run_state("going-on-4") == "running"
    world.answer(world.people["carol"], LeaseGrant.from_json((old / "kept.json").read_bytes()))
    for _ in range(5):
        for name in ESTABLISHED:
            world.work(world.people[name])
        world.referee()
        world.pass_time(60)
    assert world.run_state("going-on-4") == "succeeded"
    assert world.one("SELECT count(*) FROM audits WHERE priority >= 1") == 0, "what was owed has been done"
    for name in LIARS:
        assert world.one("SELECT status FROM workers WHERE id = ?", world.join(name).id) == "suspended"
    assert [world.run_state(run) for run in ("settled-1", "lied-about-2", "impossible-3")] == [
        "succeeded",
        "retracted",
        "failed",
    ]
    earlier = Checkpoint.verify(seen, world.hub.id)
    later = Checkpoint.verify(world.hub.log.publish(), world.hub.id)
    assert later.size > earlier.size
    with world.hub.db.read() as tx:
        proof = world.hub.log.consistency_proof(tx, earlier.size, later.size)
    assert verify_consistency(earlier.size, later.size, earlier.root, later.root, proof)
    world.hub.close()


def test_nobody_opens_a_database_of_another_version(old: Path) -> None:
    with pytest.raises(RuntimeError, match=f"bring it up to date: csci hub upgrade {old}".replace("\\", ".")):
        Hub(old)
    migrations.upgrade(old)
    Hub(old).close()
    assert migrations.upgrade(old) is None, "there is nothing left to do"
    with database(old / "hub.db") as tx:
        tx.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    for attempt in (Hub, migrations.upgrade):
        with pytest.raises((RuntimeError, UpgradeError), match="A newer csci has served this hub"):
            attempt(old)


def test_a_step_that_fails_changes_nothing(old: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before, version = contents(old / "hub.db"), migrations.version_of(old)

    def trip(tx: sqlite3.Connection, _: Schema) -> None:
        tx.execute("DROP TABLE votes")
        tx.execute("UPDATE workers SET name = 'gone'")
        raise KeyboardInterrupt

    monkeypatch.setattr(migrations, "STEPS", {version + 1: trip})
    with pytest.raises(KeyboardInterrupt):
        migrations.upgrade(old)
    assert (contents(old / "hub.db"), migrations.version_of(old)) == (before, version)
    monkeypatch.undo()
    migrations.upgrade(old)
    Hub(old).close()


def test_what_would_not_work_is_found_out_beforehand(old: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(reason: str, kind: type[Exception] = UpgradeError) -> None:
        version = migrations.version_of(old)
        with pytest.raises(kind, match=reason):
            migrations.upgrade(old)
        assert migrations.version_of(old) == version
        assert list(old.glob("before-upgrade-*")) == []

    with monkeypatch.context() as patch:
        patch.setattr(migrations.shutil, "disk_usage", lambda _: namedtuple("Usage", "free")(1000))
        refused("MiB of free disk space")
    with database(old / "hub.db") as tx:
        unit = tx.execute("SELECT unit FROM jobs WHERE state = 'open'").fetchone()[0]
        other = json.dumps({**json.loads(unit), "runtime": "csci-wasi-0"})
        tx.execute("UPDATE jobs SET unit = ? WHERE state = 'open'", (other,))
    refused("was started under another runtime", Conflict)
    with database(old / "hub.db") as tx:
        tx.execute("UPDATE jobs SET unit = ? WHERE state = 'open'", (unit,))
        tx.execute("DELETE FROM workers WHERE name = 'carol'")
    refused("something is missing that leases refers to")


def test_a_damaged_database_is_left_alone(old: Path) -> None:
    data = bytearray((old / "hub.db").read_bytes())
    data[8192 * 2 : 8192 * 4] = b"\xff" * 8192 * 2
    (old / "hub.db").write_bytes(data)
    with pytest.raises((UpgradeError, sqlite3.DatabaseError)):
        migrations.upgrade(old)
    assert (old / "hub.db").read_bytes() == data


# --- for whoever changes the schema next ----------------------------------------------------------------

BEFORE = """
CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT NOT NULL, shoe_size INTEGER) STRICT;
CREATE TABLE pets (name TEXT NOT NULL, owner INTEGER NOT NULL REFERENCES people (id)) STRICT;
CREATE TABLE plants (name TEXT NOT NULL) STRICT;
CREATE INDEX pets_by_owner ON pets (owner);
"""
AFTER = """
CREATE TABLE people (
    id   INTEGER PRIMARY KEY,
    pets INTEGER NOT NULL,                -- how many; kept by a trigger
    name TEXT NOT NULL CHECK (name != '')
) STRICT;
CREATE TABLE pets (name TEXT NOT NULL, owner INTEGER NOT NULL REFERENCES people (id)) STRICT;
CREATE TABLE names (name TEXT PRIMARY KEY, times INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE INDEX pets_by_name ON pets (name);
CREATE TRIGGER pets_come AFTER INSERT ON pets BEGIN
    UPDATE people SET pets = pets + 1 WHERE id = new.owner;
END;
"""


def made_by(script: str) -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.executescript(script)
    connection.execute("PRAGMA legacy_alter_table = ON")
    return connection


def test_changing_everything_at_once() -> None:
    old, after = made_by(BEFORE), Schema.of(made_by(AFTER))
    old.execute("INSERT INTO people (id, name, shoe_size) VALUES (7, 'Ada', 38), (9, 'Bob', 44)")
    old.execute("INSERT INTO pets (name, owner) VALUES ('Rex', 7), ('Mia', 7), ('Rex', 9)")
    changes = {
        "columns": {"people.pets": "SELECT count(*) FROM pets WHERE owner = old.id"},
        "tables": {"names": ["INSERT INTO names (name, times) SELECT name, count(*) FROM pets GROUP BY name"]},
        "forgotten": ["people.shoe_size", "plants"],
    }
    for name, missing in (
        ("columns", {"people.pets": "what goes into the new column people.pets"}),
        ("tables", {"names": "what goes into the new table names"}),
        ("forgotten", {"plants": "that people.shoe_size is no longer needed, that plants is no longer needed"}),
    ):
        ((_, complaint),) = missing.items()
        with pytest.raises(UpgradeError, match=f"^the step to the new schema does not say {complaint}$"):
            adopt(old, after, **{**changes, name: type(changes[name])()})  # type: ignore[arg-type, call-overload]
    adopt(old, after, **changes)  # type: ignore[arg-type]
    assert Schema.of(old).differences(after) == []
    old.execute("INSERT INTO pets (name, owner) VALUES ('Kim', 9)")
    assert [tuple(row) for row in old.execute("SELECT id, name, pets FROM people ORDER BY id")] == [
        (7, "Ada", 2),
        (9, "Bob", 2),
    ]
    assert [tuple(row) for row in old.execute("SELECT * FROM names ORDER BY name")] == [("Mia", 1), ("Rex", 2)]
    assert old.execute("PRAGMA foreign_key_check").fetchall() == []


def test_the_schema_of_a_version_in_between(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A hub that missed a version gets the schema of that one first, as it was written down before it changed."""
    newest = Schema.at(SCHEMA_VERSION, tmp_path)
    (tmp_path / f"{SCHEMA_VERSION}.json").write_text(newest.frozen(), encoding="utf-8")
    monkeypatch.setattr(migrations, "FROZEN", tmp_path)
    monkeypatch.setattr(migrations, "SCHEMA_VERSION", SCHEMA_VERSION + 1)
    assert Schema.at(SCHEMA_VERSION, tmp_path) == newest


def test_the_copy_is_private_and_replaces_an_earlier_one(old: Path) -> None:
    version = migrations.version_of(old)
    shutil.copy(old / "hub.toml", old / f"before-upgrade-{version}.db")
    copy = migrations.upgrade(old)
    assert copy == old / f"before-upgrade-{version}.db"
    with database(copy) as tx:
        assert tx.execute("PRAGMA user_version").fetchone()[0] == version
    if migrations.os.name == "posix":
        assert copy.stat().st_mode & 0o777 == 0o600
    assert list(old.glob("*.partial")) == []


def test_a_new_hub_needs_no_step(tmp_path: Path) -> None:
    Database(tmp_path / "hub.db", durable=False).close()
    assert migrations.upgrade(tmp_path) is None
