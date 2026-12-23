"""Uploads: strangers writing files to somebody else's disk."""

from __future__ import annotations

import asyncio
import threading
from collections import namedtuple
from functools import partial
from pathlib import Path

import pytest

from csci.blobs import BlobWriter
from csci.canonical import digest_bytes
from csci.hub import app, state
from csci.identity import Identity
from csci.model import Limits
from csci.protocol import LeaseGrant
from csci.transport import H_BODY, body_hash
from tests.hub.world import World, output_of, simple_graph
from tests.net.support import Pending, Wire, endless, eventually

LIMIT = 100_000


def begin(wire: Wire, who: Identity, grant: LeaseGrant, data: bytes, body: object = None, **options: object) -> Pending:
    """Start uploading ``data`` for a task, or claim to while sending ``body``."""
    path = f"/v1/leases/{grant.lease}/outputs/{digest_bytes(data)}"
    headers = wire.headers(who, "PUT", path, data)
    return wire.begin("PUT", path, data if body is None else body, headers, **options)  # type: ignore[arg-type]


def leftovers(world: World) -> list[Path]:
    return list((world.root / "blobs" / "incoming").iterdir())


@pytest.fixture
def alice(world: World) -> Identity:
    world.submit(simple_graph(2, limits=Limits(output_bytes=LIMIT)))
    return world.join("alice")


@pytest.fixture
def grant(world: World, alice: Identity) -> LeaseGrant:
    (grant,) = world.lease(alice)
    return grant


def test_a_lease_allows_so_much_and_no_more(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    first, second = b"a" * 60_000, b"b" * 40_001
    assert begin(wire, alice, grant, first).answer().status == 200
    answer = begin(wire, alice, grant, second).answer()
    assert (answer.status, answer.error) == (413, "blob is larger than 40000 bytes")
    assert begin(wire, alice, grant, second[1:]).answer().status == 200
    assert begin(wire, alice, grant, first).answer().status == 200, "sending the same file again uses nothing up"
    assert begin(wire, alice, grant, b"!").answer().status == 413
    assert digest_bytes(second) not in wire.world.hub.blobs
    assert leftovers(wire.world) == []


def test_an_endless_upload_is_cut_short(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    upload = begin(wire, alice, grant, b"whatever", endless())
    assert upload.answer().status == 413
    assert LIMIT < upload.taken <= LIMIT + 65536
    assert leftovers(wire.world) == []


def test_an_upload_that_announces_too_much_is_not_even_begun(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    data = b"x" * (LIMIT + 1)
    path = f"/v1/leases/{grant.lease}/outputs/{digest_bytes(data)}"
    headers = {**wire.headers(alice, "PUT", path, data), "Content-Length": str(len(data))}
    upload = wire.begin("PUT", path, data, headers)
    assert (upload.answer().status, upload.asked) == (413, False)


def test_a_file_is_what_its_name_says(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    world, data = wire.world, b"the real output"
    path = f"/v1/leases/{grant.lease}/outputs/{digest_bytes(data)}"
    # The request is signed for another body than the one the path names.
    headers = {**wire.headers(alice, "PUT", path, b"something else")}
    assert wire.ask("PUT", path, b"something else", headers).status == 401
    # It is signed for the right one, and another one arrives: perhaps a proxy's doing, so the caller may try again.
    for wrong in (b"", data[:-1], data + b"!", b"something else"):
        answer = begin(wire, alice, grant, data, wrong).answer()
        assert (answer.status, answer.error) == (401, "the body does not match the signed request")
    assert digest_bytes(data) not in world.hub.blobs
    assert leftovers(world) == []
    assert world.one("SELECT count(*) FROM uploads") == 0


@pytest.mark.parametrize(
    "digest", ["x", "sha256:..", "sha256:" + "0" * 63, "sha256:" + "0" * 65, "SHA256:" + "0" * 64, "sha256:" + "A" * 64]
)
def test_malformed_digests(wire: Wire, alice: Identity, grant: LeaseGrant, digest: str) -> None:
    path = f"/v1/leases/{grant.lease}/outputs/{digest}"
    answer = wire.ask("PUT", path, b"x", {H_BODY: body_hash(b"x")})
    assert (answer.status, answer.error) == (400, "malformed digest")


def test_nobody_uploads_for_somebody_else_or_too_late(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    world, mallory = wire.world, wire.world.join("mallory")
    refused = begin(wire, mallory, grant, b"junk")
    answer = refused.answer()
    assert (answer.status, answer.error, refused.asked) == (404, "no such lease", False)
    world.give_up(alice, grant, "shutdown")
    refused = begin(wire, alice, grant, b"junk")
    assert (refused.answer().status, refused.asked) == (404, False)


def test_nothing_is_stored_for_a_task_that_is_decided(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    world = wire.world
    world.pass_time(61)  # nobody has heard of Alice for a while, so others get her task
    for name in ("bob", "carol"):
        world.work(world.join(name, approved=True))
    refused = begin(wire, alice, grant, b"late")
    answer = refused.answer()
    assert (answer.status, answer.error, refused.asked) == (410, "this task is already accepted", False)
    assert digest_bytes(b"late") not in world.hub.blobs


def test_two_volunteers_with_the_same_answer_at_the_same_time(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    world, bob = wire.world, wire.world.join("bob")
    others = {other.unit.key: other for other in world.lease(bob, 2)}
    other = others[grant.unit.key]
    outcome, (data,) = world.truth(grant.unit)
    both = threading.Event()
    uploads = [
        begin(wire, who, lease, data, [data[:5], both, data[5:]]) for who, lease in ((alice, grant), (bob, other))
    ]
    eventually(lambda: all(upload.taken == 5 for upload in uploads))
    both.set()
    assert [upload.answer().status for upload in uploads] == [200, 200]
    assert world.hub.blobs.get(digest_bytes(data)) == data
    for who, lease in ((alice, grant), (bob, other)):
        world.hub.vote(who.id, lease.lease, world.ballot(who, lease, outcome))
    assert leftovers(world) == []


def test_uploads_side_by_side_cannot_multiply_the_allowance(wire: Wire, alice: Identity, grant: LeaseGrant) -> None:
    """Each would be granted all that is left when it starts. Only the latest one may go on."""
    world, never, uploads = wire.world, threading.Event(), []
    before = set(world.hub.blobs)
    for number in range(20):
        data = bytes([number]) * LIMIT
        uploads.append(begin(wire, alice, grant, data, [data[:-1], never, data[-1:]]))
        eventually(lambda taken=uploads[-1]: taken.taken == LIMIT - 1)
        eventually(lambda: len(leftovers(world)) == 1, "the upload before to go away")
    for upload in uploads[:-1]:
        answer = upload.answer()
        assert (answer.status, answer.error) == (409, "another upload for the same task took over")
    never.set()
    assert uploads[-1].answer().status == 200
    assert set(world.hub.blobs) - before == {digest_bytes(data)}, "the latest one and nothing else"
    assert leftovers(world) == []


def test_an_upload_that_is_replaced_at_the_last_moment_still_counts(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next upload begins while the hub is syncing this one to its disk. It is there, so it uses up the allowance."""
    world, syncing, go_on, real = wire.world, threading.Event(), threading.Event(), BlobWriter.commit

    def slow_commit(writer: BlobWriter) -> None:
        syncing.set()
        assert go_on.wait(20)
        real(writer)

    monkeypatch.setattr(BlobWriter, "commit", slow_commit)
    before = set(world.hub.blobs)
    uploads = [begin(wire, alice, grant, b"0" * LIMIT)]
    assert syncing.wait(10)
    uploads += [begin(wire, alice, grant, bytes([number]) * LIMIT) for number in range(1, 5)]
    eventually(
        lambda: sum(upload.future.done() for upload in uploads) == 3, "all but the first and the last to give up"
    )
    go_on.set()
    first, *others = (upload.answer().status for upload in uploads)
    assert (first, sorted(others)) == (200, [409, 409, 409, 413])
    assert len(set(world.hub.blobs) - before) == 1
    assert world.one("SELECT sum(size) FROM uploads") == LIMIT, "nothing is on the disk that is not accounted for"


def test_uploads_that_have_ended_are_forgotten(world: World) -> None:
    """However they end. A hub sees millions of them."""
    api, order = app.Api(world.hub, dict), list[str]()

    async def upload(name: str, seconds: float) -> None:
        order.append(f"{name} begins")
        try:
            await asyncio.sleep(seconds)
            if name == "broken":
                raise ConnectionError
        finally:
            order.append(f"{name} ends")

    async def everything() -> list[object]:
        def start(name: str, seconds: float, task: str = "t") -> asyncio.Task[None]:
            return asyncio.create_task(api.latest(("alice", task), partial(upload, name, seconds)))

        tasks = [
            start("slow", 9),
            start("slower", 9),
            start("broken", 0.01),
            start("other", 0.02, "u"),
            start("gone", 9, "v"),
        ]
        await asyncio.sleep(0.01)
        tasks[-1].cancel()
        await asyncio.sleep(0.02)
        tasks.append(start("last", 0))
        return await asyncio.gather(*tasks, return_exceptions=True)

    results = asyncio.run(everything())
    kinds = [type(result).__name__ for result in results]
    assert kinds == ["Conflict", "Conflict", "ConnectionError", "NoneType", "CancelledError", "NoneType"]
    assert api._uploading == {}
    assert "slower begins" not in order, "it was replaced before its turn came"
    assert order.index("slow ends") < order.index("broken begins")


def test_an_upload_from_a_connection_that_died_does_not_lock_the_task(
    wire: Wire, alice: Identity, grant: LeaseGrant
) -> None:
    data, never = b"finished after hours", threading.Event()
    dead = begin(wire, alice, grant, data, [data[:4], never])
    eventually(lambda: dead.taken)
    assert begin(wire, alice, grant, data).answer().status == 200
    assert dead.answer().status == 409
    never.set()


def test_hanging_up_or_falling_asleep_leaves_nothing_behind(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app, "BODY_IDLE_SECONDS", 0.05)
    data, morning = b"half of it", threading.Event()
    begin(wire, alice, grant, data, [data[:4]], cut=True).answer()
    assert begin(wire, alice, grant, data, [data[:4], morning]).answer().status == 408
    morning.set()
    assert leftovers(wire.world) == []
    assert wire.world.one("SELECT count(*) FROM uploads") == 0


def test_taking_a_task_again_and_again_does_not_fill_the_disk(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every lease comes with an allowance. Uploading and giving the task back in a loop costs a volunteer nothing."""
    monkeypatch.setattr(app, "MAX_LITTER_BYTES", 3 * LIMIT)
    world = wire.world
    statuses = []
    for number in range(8):
        statuses.append(begin(wire, alice, grant, bytes([number]) * LIMIT).answer().status)
        if number % 2:
            world.give_up(alice, grant, "shutdown")
        else:
            world.pass_time(61)
        (grant,) = world.lease(alice)
    assert statuses == [200] * 4 + [429] * 4
    bob = world.join("bob")
    (other,) = world.lease(bob)
    assert begin(wire, bob, other, b"his own").answer().status == 200, "others are not affected"


def test_coming_second_is_no_offence(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A volunteer whose result arrives just after the decision uploaded for nothing, but it takes no space of its own."""
    monkeypatch.setattr(app, "MAX_LITTER_BYTES", 0)
    world = wire.world
    world.pass_time(61)
    for name in ("bob", "carol"):
        world.work(world.join(name, approved=True))
    result = output_of(grant.unit)
    with world.hub.db.write() as tx:  # what remains if alice had uploaded just before
        row = (grant.lease, digest_bytes(result), 10**6, alice.id)
        tx.execute("INSERT INTO uploads (lease, digest, size, worker) VALUES (?, ?, ?, ?)", row)
    assert world.one("SELECT state FROM leases WHERE id = ?", grant.lease) == "revoked"
    world.submit(simple_graph(1, name="more", args=["more"], limits=Limits(output_bytes=LIMIT)))
    (another,) = world.lease(alice)
    assert begin(wire, alice, another, b"on time").answer().status == 200


def test_results_of_a_cancelled_computation_were_not_left_behind(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After an hour the hub forgot that they had been handed in, and for a day it refused whatever alice computed."""
    monkeypatch.setattr(app, "MAX_LITTER_BYTES", 0)
    world = wire.world
    world.answer(alice, grant)
    with world.hub.db.write() as tx:
        tx.execute("UPDATE uploads SET size = 1000000")
    world.hub.cancel(str(world.one("SELECT id FROM runs")))
    world.pass_time(3700)
    world.hub.collect_garbage()
    assert world.one("SELECT count(*) FROM leases") == 0
    world.submit(simple_graph(1, name="corrected", args=["corrected"], limits=Limits(output_bytes=LIMIT)))
    (another,) = world.lease(alice)
    assert begin(wire, alice, another, b"on time").answer().status == 200


Usage = namedtuple("Usage", "total used free")


def test_uploads_stop_before_the_disk_is_full(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app, "DISK_CHECK_BYTES", 10_000)
    free = [5000, 5000, 5000, -1]
    monkeypatch.setattr(state.shutil, "disk_usage", lambda _: Usage(0, 0, free.pop(0)))
    upload = begin(wire, alice, grant, b"whatever", endless(b"x" * 5000))
    answer = upload.answer()
    assert (answer.status, answer.error) == (507, "the hub is low on disk space")
    assert upload.taken == 30_000, "one look before it starts, and one every 10,000 bytes"
    assert leftovers(wire.world) == []


@pytest.mark.parametrize("step", ["write", "commit"])
def test_a_disk_that_is_full_after_all(
    wire: Wire, alice: Identity, grant: LeaseGrant, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    """The caller hears that the hub is in trouble, not that the result was refused."""

    def full(*_: object) -> None:
        raise OSError(28, "No space left on device", str(wire.world.root))

    monkeypatch.setattr(f"csci.blobs.BlobWriter.{step}", full)
    answer = begin(wire, alice, grant, b"output").answer()
    assert (answer.status, answer.json) == (500, {"error": "internal error"})
    assert leftovers(wire.world) == []
    assert digest_bytes(b"output") not in wire.world.hub.blobs


def test_scientists_need_permission(wire: Wire, alice: Identity) -> None:
    data, scientist = b"an input file", wire.world.scientist
    path = f"/v1/blobs/{digest_bytes(data)}"
    refused = wire.signed(alice, "PUT", path, data)
    assert refused.status == 403
    assert digest_bytes(data) not in wire.world.hub.blobs
    assert wire.signed(scientist, "PUT", path, data).status == 200
    assert wire.world.hub.blobs.get(digest_bytes(data)) == data
    assert wire.ask("GET", path).status == 404, "not public before a computation refers to it"
    wire.world.hub.revoke(scientist.id)
    assert wire.signed(scientist, "PUT", path, data).status == 403


def test_scientists_cannot_fill_the_disk_either(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = World(tmp_path / "hub", max_blob_bytes=1000)
    wire = Wire(world)
    data = b"x" * 1001
    path = f"/v1/blobs/{digest_bytes(data)}"
    assert wire.signed(world.scientist, "PUT", path, data).status == 413
    monkeypatch.setattr(state.shutil, "disk_usage", lambda _: Usage(0, 0, -1))
    upload = wire.begin("PUT", path, b"x", wire.headers(world.scientist, "PUT", path, data))
    assert (upload.answer().status, upload.asked) == (507, False)
    wire.close()
