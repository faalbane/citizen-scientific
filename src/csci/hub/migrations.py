"""Bringing the database of an older csci up to date.

One version of csci after another serves the same hub, for years. So the database says which version of the schema it has,
every change of the schema is a step from one version to the next, and a database of any other version is not opened. Only
``csci hub upgrade`` and ``csci hub serve`` take these steps, while nobody else serves the hub. Looking at a hub must change
nothing, least of all for a server of the older version that is still running.

Before the first step, the database is checked, because a damaged one only gets worse, and copied. Every step is one
transaction: whatever happens, the database has one of the versions, completely.

How to change the schema: see "Changing the database" in CONTRIBUTING.md.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Final

from csci.hub.core import Hub
from csci.hub.db import SCHEMA_VERSION, Database, wrong_version

DATABASE: Final = "hub.db"
ROOM_FACTOR: Final = 3  # the copy, the tables written anew, and the same once more in the write-ahead log

FROZEN: Final = resources.files("csci.hub").joinpath("schemas")  # of all versions between the first and the newest

Say = Callable[[str], None]


class UpgradeError(Exception):
    """The database cannot be brought up to date. It is as it was."""


# --- what a database looks like -------------------------------------------------------------------------


@dataclass(frozen=True)
class Schema:
    """Everything that ``CREATE`` statements have made, by kind and name."""

    tables: Mapping[str, str]
    others: Mapping[str, str]  # indexes and triggers, which follow from the tables
    columns: Mapping[str, Sequence[str]]

    @classmethod
    def of(cls, tx: sqlite3.Connection) -> Schema:
        found: dict[bool, dict[str, str]] = {True: {}, False: {}}
        rows = tx.execute("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name")
        for kind, name, sql in rows:
            if not name.startswith("sqlite_"):
                found[kind == "table"][name] = sql
        columns = {name: [row[1] for row in tx.execute(f'PRAGMA table_info("{name}")')] for name in found[True]}
        return cls(found[True], found[False], columns)

    @classmethod
    def at(cls, version: int, workspace: Path) -> Schema:
        """How the database looked, or looks, with this version of the schema."""
        with tempfile.TemporaryDirectory(prefix=".csci-schema-", dir=workspace) as scratch:
            if version == SCHEMA_VERSION:  # what a new hub gets, so that there is only one place to change it
                fresh = Database(Path(scratch) / DATABASE, durable=False)
                try:
                    with fresh.write() as tx:
                        return cls.of(tx)
                finally:
                    fresh.close()
            with contextlib.closing(sqlite3.connect(Path(scratch) / DATABASE, isolation_level=None)) as empty:
                for statement in json.loads(FROZEN.joinpath(f"{version}.json").read_text(encoding="utf-8")):
                    empty.execute(statement)
                return cls.of(empty)

    def frozen(self) -> str:
        """For ``csci/hub/schemas``, before the next version makes this one a thing of the past."""
        return json.dumps([*self.tables.values(), *self.others.values()], indent=1) + "\n"

    def differences(self, other: Schema) -> list[str]:
        """Where ``other`` is not the same, apart from comments and spaces."""
        found = []
        for mine, theirs in ((self.tables, other.tables), (self.others, other.others)):
            for name in sorted({*mine, *theirs}):
                if _plain(mine.get(name, "")) != _plain(theirs.get(name, "")):
                    found.append(name)
        return found


def _plain(sql: str) -> str:
    return " ".join(re.sub(r"--[^\n]*", "", sql).split())


# --- steps ----------------------------------------------------------------------------------------------


def adopt(
    tx: sqlite3.Connection,
    schema: Schema,
    *,
    columns: Mapping[str, str],
    tables: Mapping[str, Sequence[str]],
    forgotten: Sequence[str] = (),
) -> None:
    """Give the database exactly ``schema``, and keep every row.

    Whoever adds something has to say what it means for the rows that are there already, even if that is the default:
    ``columns`` has an SQL expression for every new column, such as ``{"jobs.looked": "0"}``, in which the row from before is
    ``old``. ``tables`` has the statements that fill every new table. They run when all rows are in place and no trigger is.
    ``forgotten`` names the columns and tables that are no longer needed.
    """
    before = Schema.of(tx)
    _check_that_nothing_is_overlooked(before, schema, columns, tables, forgotten)
    for (
        name,
        sql,
    ) in before.others.items():  # indexes and triggers go first, or they would slow down and count the copying
        tx.execute(f'DROP {"TRIGGER" if sql.lstrip().upper().startswith("CREATE TRIGGER") else "INDEX"} "{name}"')
    for name, sql in schema.tables.items():
        if name not in before.tables:
            tx.execute(sql)
        elif _plain(sql) != _plain(before.tables[name]):
            # SQLite can add a column to a table, but hardly change anything else about it. Writing it again always works.
            tx.execute(f'ALTER TABLE "{name}" RENAME TO "before_{name}"')
            tx.execute(sql)
            source = {
                column: f'old."{column}"' if column in before.columns[name] else f"({columns[f'{name}.{column}']})"
                for column in schema.columns[name]
            }
            names = ", ".join(f'"{column}"' for column in source)
            tx.execute(
                f'INSERT INTO "{name}" ({names}) SELECT {", ".join(source.values())} FROM "before_{name}" AS old'
            )
            tx.execute(f'DROP TABLE "before_{name}"')
    for name in before.tables.keys() - schema.tables.keys():
        tx.execute(f'DROP TABLE "{name}"')
    for name in schema.tables.keys() - before.tables.keys():
        for statement in tables[name]:
            tx.execute(statement)
    for sql in schema.others.values():
        tx.execute(sql)


def _check_that_nothing_is_overlooked(
    before: Schema,
    schema: Schema,
    columns: Mapping[str, str],
    tables: Mapping[str, Sequence[str]],
    forgotten: Sequence[str],
) -> None:
    def cells(mine: Schema, theirs: Schema) -> set[str]:
        both = mine.tables.keys() & theirs.tables.keys()
        return {
            f"{name}.{column}" for name in both for column in mine.columns[name] if column not in theirs.columns[name]
        }

    added, gone = cells(schema, before), cells(before, schema) | (before.tables.keys() - schema.tables.keys())
    wrong = [
        *(f"what goes into the new column {name}" for name in sorted(added - columns.keys())),
        *(
            f"what goes into the new table {name}"
            for name in sorted(schema.tables.keys() - before.tables.keys() - tables.keys())
        ),
        *(f"that {name} is no longer needed" for name in sorted(gone - set(forgotten))),
    ]
    if wrong:
        raise UpgradeError(f"the step to the new schema does not say {', '.join(wrong)}")


def _to_2(tx: sqlite3.Connection, schema: Schema) -> None:
    """Everything that changed before the first release."""
    adopt(tx, schema, columns={}, tables={})


# What brings a database to the version that is the key, from the one before. Each gets the schema of its own version.
STEPS: Final[Mapping[int, Callable[[sqlite3.Connection, Schema], None]]] = {2: _to_2}


# --- the upgrade ----------------------------------------------------------------------------------------


def version_of(root: Path) -> int:
    """The version of the schema of the hub in ``root``."""
    with contextlib.closing(sqlite3.connect(root / DATABASE)) as database:
        return int(database.execute("PRAGMA user_version").fetchone()[0])


def upgrade(root: Path, say: Say = lambda _: None) -> Path | None:
    """Bring the hub in ``root`` up to date. Nobody else may be serving it.

    Returns where the copy of the database from before is, or None if there was nothing to do.
    """
    found = version_of(root)
    if found in (0, SCHEMA_VERSION):  # 0: nothing has been written to it yet
        return None
    if found > SCHEMA_VERSION:
        raise UpgradeError(wrong_version(root / DATABASE, found))
    with contextlib.closing(sqlite3.connect(root / DATABASE, timeout=30, isolation_level=None)) as database:
        database.row_factory = sqlite3.Row
        say(f"Checking the database, which has version {found} of the schema")
        _check(database, root)
        copy = root / f"before-upgrade-{found}.db"
        say(f"Copying it to {copy}")
        _copy(database, copy)
        database.execute("PRAGMA synchronous = FULL")
        database.execute("PRAGMA foreign_keys = OFF")  # while tables are replaced; checked at the end of every step
        database.execute("PRAGMA legacy_alter_table = ON")  # renaming a table leaves those alone that refer to it
        for version in range(found + 1, SCHEMA_VERSION + 1):
            say(f"Changing it to version {version}")
            _take(database, version, Schema.at(version, root))
    return copy


def _check(database: sqlite3.Connection, root: Path) -> None:
    """Find out beforehand what would go wrong in the middle, or afterwards."""
    answer = [row[0] for row in database.execute("PRAGMA quick_check(3)")]
    if answer != ["ok"]:
        raise UpgradeError(f"the database is damaged ({'; '.join(answer)}). Restore it from a backup")
    _check_references(database)
    # Under another runtime nobody could finish what has been begun, and the csci that could would no longer open the hub.
    Hub._refuse_foreign_runtime(database)
    size = sum(path.stat().st_size for path in root.glob(f"{DATABASE}*"))
    if shutil.disk_usage(root).free < ROOM_FACTOR * size:
        raise UpgradeError(
            f"this takes {ROOM_FACTOR * size // 2**20 + 1} MiB of free disk space in {root}, and there is less"
        )


def _check_references(database: sqlite3.Connection) -> None:
    broken = {row["table"] for row in database.execute("PRAGMA foreign_key_check")}
    if broken:
        raise UpgradeError(f"something is missing that {', '.join(sorted(broken))} refers to")


def _copy(database: sqlite3.Connection, target: Path) -> None:
    partial = target.with_suffix(".partial")
    partial.unlink(missing_ok=True)
    try:
        # It holds results that nobody may know yet.
        os.close(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with contextlib.closing(sqlite3.connect(partial)) as destination:
            database.backup(destination)
        with partial.open("rb+") as handle:
            os.fsync(handle.fileno())
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)


def _take(database: sqlite3.Connection, version: int, schema: Schema) -> None:
    database.execute("BEGIN IMMEDIATE")
    try:
        STEPS[version](database, schema)
        _check_references(database)
        database.execute(f"PRAGMA user_version = {version}")
    except BaseException:
        database.execute("ROLLBACK")
        raise
    database.execute("COMMIT")
