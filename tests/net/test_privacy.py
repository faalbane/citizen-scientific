"""What others returned stays secret until a task is decided. Whoever could find out would not have to compute it."""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from csci import Graph, certificate
from csci.canonical import digest_bytes
from csci.hub.server import Service
from csci.identity import Identity
from csci.model import Outcome, Unit
from csci.protocol import LeaseGrant
from csci.transport import H_HUB_SIGNATURE, H_NONCE
from tests.hub.world import World, outcome_with, output_of, simple_graph, truth
from tests.net.support import Answer, Wire

Behaviour = Callable[[Unit], tuple[Outcome, list[bytes]]]


def lie(unit: Unit) -> tuple[Outcome, list[bytes]]:
    return outcome_with(output_of(unit, "wrong "))  # as long as the truth, and also a success


def put(wire: Wire, who: Identity, grant: LeaseGrant, data: bytes) -> Answer:
    return wire.signed(who, "PUT", f"/v1/leases/{grant.lease}/outputs/{digest_bytes(data)}", data)


def without_signature(answer: Answer) -> tuple[int, dict[str, str], bytes]:
    return (
        answer.status,
        {name: value for name, value in answer.headers.items() if name != H_HUB_SIGNATURE.lower()},
        answer.body,
    )


@pytest.fixture
def pair(world: World) -> tuple[Identity, Identity, LeaseGrant, LeaseGrant]:
    """Two volunteers who hold the same task."""
    world.submit(simple_graph())
    alice, bob = world.join("alice"), world.join("bob")
    return alice, bob, world.lease(alice)[0], world.lease(bob)[0]


def test_uploading_does_not_tell_whether_somebody_was_faster(
    wire: Wire, pair: tuple[Identity, Identity, LeaseGrant, LeaseGrant]
) -> None:
    alice, bob, hers, his = pair
    first = put(wire, alice, hers, b"the answer")
    second = put(wire, bob, his, b"the answer")
    other = put(wire, bob, his, b"another answer")
    assert first.status == 200
    assert without_signature(first) == without_signature(second) == without_signature(other)


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_an_undecided_output_looks_like_one_that_does_not_exist(
    wire: Wire, pair: tuple[Identity, Identity, LeaseGrant, LeaseGrant], method: str
) -> None:
    alice, _, hers, _ = pair
    put(wire, alice, hers, b"the answer")
    known, unknown = (wire.ask(method, f"/v1/blobs/{digest_bytes(data)}") for data in (b"the answer", b"never seen"))
    assert known.status == 404
    assert without_signature(known) == without_signature(unknown)


def test_a_public_file_does_not_change_when_somebody_uploads_it_again(wire: Wire) -> None:
    """Many tasks have the same few answers. The date of a file must not say that somebody has just returned it."""
    world = wire.world
    world.submit(simple_graph(2))
    alice, mallory = world.join("alice", approved=True), world.join("mallory", approved=True)
    known: list[bytes] = []

    def zero(_: Unit) -> tuple[Outcome, list[bytes]]:
        known.append(b"0\n")
        return outcome_with(b"0\n")

    hers = {grant.unit.key: grant for grant in world.lease(alice, 2)}
    theirs = {grant.unit.key: grant for grant in world.lease(mallory, 2)}
    decided, open_task = hers
    world.answer(alice, hers[decided], zero)
    world.answer(mallory, theirs[decided], zero)
    path = f"/v1/blobs/{digest_bytes(known[0])}"
    os.utime(world.hub.blobs.path(digest_bytes(known[0])), (10**9, 10**9))
    before = {method: wire.ask(method, path) for method in ("GET", "HEAD")}
    assert before["GET"].status == 200
    assert put(wire, alice, hers[open_task], known[0]).status == 200
    for method, answer in before.items():
        assert wire.ask(method, path) == answer
    assert before["GET"].headers["etag"] == f'"{digest_bytes(known[0])}"', "browsers and caches can still use it"


def test_the_health_report_does_not_measure_uploads(
    world: World, pair: tuple[Identity, Identity, LeaseGrant, LeaseGrant]
) -> None:
    """Bytes free on the disk would do: they go down only if nobody had uploaded the same file before."""
    alice, _, hers, _ = pair
    wire = Wire(world, Service(world.hub).health)
    before = wire.ask("GET", "/healthz")
    put(wire, alice, hers, b"x" * 1_000_000)
    assert without_signature(wire.ask("GET", "/healthz")) == without_signature(before)
    wire.close()


def everything_public(wire: Wire, run: str, people: list[Identity], outputs: list[bytes]) -> dict[str, object]:
    """Every public answer there is, as seen by somebody who suspects what the outputs could be."""
    digests = [digest_bytes(data) for data in outputs]
    paths = ["/healthz", "/v1/hub", "/v1/stats", "/v1/runs", f"/v1/runs/{run}", f"/v1/runs/{run}/nodes/0"]
    paths += [f"/v1/runs/{run}/contributors", "/v1/workers", *(f"/v1/workers/{who.id}" for who in people)]
    paths += ["/v1/log/checkpoint", "/v1/log/recent", "/v1/log/entries/0", "/v1/log/entries/1", "/v1/log/leaves/9"]
    paths += ["/v1/log/retracted/9", *(f"/v1/blobs/{digest}" for digest in digests)]
    nonce = {H_NONCE: "0" * 32}
    return {f"{method} {path}": wire.ask(method, path, headers=nonce) for path in paths for method in ("GET", "HEAD")}


def searches() -> Graph:
    """Two tasks whose results a checker still has to look at."""
    graph = Graph("searches")
    kernel, checker = graph.kernel("k", b"kernel"), graph.kernel("checker", b"checker")
    for number in range(2):
        graph.task(f"t{number}", kernel, args=[number], verify=certificate(checker, outputs=["stdout"]))
    return graph


@pytest.mark.parametrize(
    ("graph", "one", "other"),
    [
        pytest.param(simple_graph(2), [truth], [lie], id="what the first volunteer returned"),
        pytest.param(simple_graph(2), [truth, truth], [truth, lie], id="whether two volunteers agree"),
        pytest.param(searches(), [truth], [lie], id="what somebody claims to have found"),
    ],
)
def test_nobody_can_tell_from_outside(
    tmp_path: Path, graph: Graph, one: list[Behaviour], other: list[Behaviour]
) -> None:
    """Two hubs with one key and one history differ only in what volunteers returned for an undecided task."""
    World(tmp_path / "one").hub.close()
    shutil.copytree(tmp_path / "one", tmp_path / "other")
    views = []
    for name, behaviours in (("one", one), ("other", other)):
        world = World(tmp_path / name, audit_rate=0)
        run = world.submit(graph)
        people = [world.join(f"volunteer {number}") for number in range(len(behaviours))]
        held = [world.lease(who)[0] for who in people]
        for who, grant, behaviour in zip(people, held, behaviours, strict=True):
            world.answer(who, grant, behaviour)
        wire = Wire(world, Service(world.hub).health)
        suspected = [output_of(held[0].unit), output_of(held[0].unit, "wrong ")]
        views.append(everything_public(wire, run, people, suspected))
        wire.close()
        world.hub.close()
    assert views[0].keys() == views[1].keys()
    for question, answer in views[0].items():
        assert answer == views[1][question], question
