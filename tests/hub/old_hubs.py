"""Hubs as earlier versions of csci left them in the middle of their work.

``tests/hub/old/schema-1.tar.gz`` was written by this program at commit d204921, with that version of the hub. Whoever gives
the database another version runs ``python -m tests.hub.old_hubs`` with the version before, and adds the files it writes. From
then on, tests/hub/test_migrations.py proves that such a hub can go on.
"""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
from pathlib import Path
from typing import Final

from csci import Graph, certificate, quorum
from csci.hub import migrations
from csci.hub.db import SCHEMA_VERSION
from tests.hub.world import World, outcome_with, output_of, simple_graph

OLD_HUBS: Final = Path(__file__).parent / "old"
ESTABLISHED: Final = ("alice", "bob", "carol")
LIARS: Final = ("mallory", "malice")
CONFIG: Final = {"audit_rate": 0}  # so that chance decides nothing


def unfinished_graph() -> Graph:
    """Six tasks that are needed by a seventh, and one whose results a checker looks at."""
    graph = Graph("going-on", title="A computation in the middle")
    kernel, checker = graph.kernel("k", b"kernel"), graph.kernel("checker", b"a checker")
    parts = [graph.task(f"part-{n}", kernel, args=["part", n], verify=quorum(2)) for n in range(6)]
    graph.task("total", kernel, args=["total"], files={f"in/{n}": p.stdout for n, p in enumerate(parts)})
    graph.task("claim", kernel, args=["claim", 1], verify=certificate(checker, outputs=["stdout"]))
    return graph


def live_a_little(root: Path) -> World:
    """A hub with something in every table of its database."""
    world = World(root, seed=3, **CONFIG)  # type: ignore[arg-type]
    for name in ESTABLISHED:
        world.join(name, streak=20)
    for name in LIARS:
        world.join(name, streak=9)
    world.join("newcomer")

    world.submit(simple_graph(2, name="settled", verify=quorum(2)))
    for name in ("alice", "bob"):
        world.work(world.people[name])
    world.referee()

    lied_about = world.submit(simple_graph(1, name="lied-about", args=["lie"], verify=quorum(2)))
    for name in LIARS:
        world.work(world.people[name], lambda unit: outcome_with(b"a lie about " + output_of(unit)))
    _audit_everything(world)
    assert world.run_state(lied_about) == "succeeded"
    world.referee()
    assert world.run_state(lied_about) == "retracted"

    world.submit(simple_graph(1, name="impossible", args=["fail"]))
    world.work(world.people["alice"])
    world.referee()

    world.submit(unfinished_graph())
    alice, bob, carol = (world.people[name] for name in ESTABLISHED)
    for who, tasks in ((alice, 3), (bob, 2)):
        for grant in world.lease(who, tasks):
            world.answer(who, grant)
    kept, returned, lost = world.lease(carol, 3)  # the first is still being computed when the hub is replaced
    world.give_up(carol, returned, "declined")
    data = output_of(lost.unit)
    world.hub.uploaded(carol.id, lost.lease, world.hub.blobs.put(data), len(data))
    world.give_up(carol, lost, "crashed")
    (root / "kept.json").write_text(json.dumps(kept.to_wire()), encoding="utf-8")

    world.hub.supplied(world.scientist.id, world.hub.blobs.put(b"sent ahead of a graph"))
    world.hub.remember_nonce(alice.id, "0123456789abcdef0123456789abcdef", int(world.clock.time) + 300)
    _audit_everything(world)
    world.hub.log.publish()
    return world


def _audit_everything(world: World) -> None:
    accepted = "SELECT id, 1, 0 FROM jobs WHERE state = 'accepted' AND NOT audited"
    with world.hub.db.write() as tx:
        tx.execute(f"INSERT OR IGNORE INTO audits (job, priority, not_before) {accepted}")


def _add(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), 0o600
    archive.addfile(info, io.BytesIO(data))


def freeze() -> list[Path]:
    """Write down a hub and a schema of the version at hand, because the next one will need both."""
    target = OLD_HUBS / f"schema-{SCHEMA_VERSION}.tar.gz"
    schema = Path(migrations.__file__).parent / "schemas" / f"{SCHEMA_VERSION}.json"
    for path in (target, schema):
        path.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        schema.write_text(migrations.Schema.at(SCHEMA_VERSION, Path(scratch)).frozen(), encoding="utf-8")
        world = live_a_little(Path(scratch) / "hub")
        tables = [str(name) for (name,) in world.rows("SELECT name FROM sqlite_master WHERE type = 'table'")]
        empty = [name for name in tables if world.one(f"SELECT count(*) FROM {name}") == 0]
        assert not empty, f"this would prove nothing about {empty}"
        world.hub.close()  # the last connection that closes writes everything into hub.db
        with tarfile.open(target, "w:gz", compresslevel=9) as archive:
            for path in sorted(world.root.rglob("*")):
                if path.is_file():
                    _add(archive, path.relative_to(world.root).as_posix(), path.read_bytes())
    return [target, schema]


def unpack(version: int, root: Path) -> None:
    with tarfile.open(OLD_HUBS / f"schema-{version}.tar.gz") as archive:
        archive.extractall(root, filter="data")


if __name__ == "__main__":
    print(*freeze(), sep="\n")
