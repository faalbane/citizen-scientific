"""Named scenarios for the hub's decisions. Each test tells one story."""

from __future__ import annotations

import contextlib
import os
import sys
import threading
import time
from collections import namedtuple
from collections.abc import Callable
from pathlib import Path

import pytest

from csci import Graph, Limits, certificate, quorum
from csci.canonical import digest_bytes
from csci.evidence import AcceptEntry, LogView, RetractEntry
from csci.hub.core import Conflict, Forbidden, Gone, Hub, HubError, NotFound, OutOfSpace, TooMany
from csci.hub.decisions import DOUBTFUL
from csci.hub.graphs import START_BATCH
from csci.identity import Identity
from csci.model import Outcome, Unit
from csci.protocol import RegisterRequest
from csci.runtime.sandbox import memory_needed
from csci.sdk import Output
from tests.hub.world import GIB, World, outcome_with, output_of, simple_graph, truth

Result = tuple[Outcome, list[bytes]]


def lie(unit: Unit) -> Result:
    return outcome_with(b"lie about " + output_of(unit))


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path, audit_rate=0)


def entries(world: World) -> list[object]:
    with world.hub.db.read() as tx:
        return [world.hub.log.entry(tx, index) for index in range(world.hub.log.size(tx))]


def receipts(world: World) -> list[AcceptEntry]:
    return [entry for entry in entries(world) if isinstance(entry, AcceptEntry)]


def about(world: World, who: Identity, column: str) -> object:
    return world.one(f"SELECT {column} FROM workers WHERE id = ?", who.id)


# --- agreement ------------------------------------------------------------------------------------------


def test_two_independent_established_volunteers_agree(world: World) -> None:
    run = world.submit(simple_graph())
    alice, bob = world.join("alice", streak=9), world.join("bob", streak=9)
    assert world.work(alice) == 1
    assert world.run_state(run) == "running", "one opinion is never enough"
    assert world.work(bob) == 1
    assert world.run_state(run) == "succeeded"
    (receipt,) = receipts(world)
    assert {vote.attestation.worker for vote in receipt.votes} == {alice.id, bob.id}
    assert all(vote.is_valid() for vote in receipt.votes)
    assert (receipt.claims.method, receipt.claims.audited) == ("quorum", False)


def test_any_disagreement_is_settled_by_execution_not_by_counting(world: World) -> None:
    run = world.submit(simple_graph(verify=quorum(3)))
    alice = world.join("alice", approved=True)
    grant = world.lease(alice)[0]
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
    world.answer(alice, grant)
    assert world.one("SELECT review FROM jobs") == "dispute"
    assert world.referee() == 1
    assert world.run_state(run) == "succeeded"
    (receipt,) = receipts(world)
    assert receipt.outcome == truth(receipt.unit)[0], "two liars against one honest volunteer still lose"
    assert [vote.attestation.worker for vote in receipt.votes] == [alice.id]
    assert len(receipt.dissent) == 2
    assert about(world, alice, "rejected") == 0


def test_one_wrong_result_costs_trust_three_cost_membership(world: World) -> None:
    world.submit(simple_graph(3))
    unlucky, alice = world.join("unlucky", streak=50), world.join("alice", approved=True)
    grants = world.lease(unlucky, 3)
    world.work(alice)
    world.answer(unlucky, grants[0], lie)
    world.referee()
    assert (about(world, unlucky, "rejected"), about(world, unlucky, "streak")) == (1, 0)
    assert about(world, unlucky, "status") == "active", "it may have been a cosmic ray"
    for grant in grants[1:]:
        world.answer(unlucky, grant, lie)
        world.referee()
    assert about(world, unlucky, "status") == "suspended"
    with pytest.raises(Forbidden, match="csci doctor"):
        world.lease(unlucky)
    world.hub.reinstate(unlucky.id)
    assert world.lease(unlucky) == []


def test_a_failure_is_confirmed_by_the_referee(world: World) -> None:
    """Claiming that a kernel crashed takes no computing at all, so agreement on it proves nothing."""
    graph = Graph("g")
    kernel = graph.kernel("k", b"kernel")
    bad = graph.task("bad", kernel, args=["fail"])
    graph.task("after", kernel, files={"in/x": bad.stdout})
    graph.task("elsewhere", kernel)
    run = world.submit(graph)
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    world.work(alice)
    world.work(bob)
    assert world.node_states(run) == {"bad": "scheduled", "after": "waiting", "elsewhere": "done"}
    world.referee()
    assert world.node_states(run) == {"bad": "failed", "after": "skipped", "elsewhere": "done"}
    assert world.run_state(run) == "failed"
    assert about(world, alice, "accepted") == 2, "reporting a real failure is honest work"


# --- trust ----------------------------------------------------------------------------------------------


def test_newcomers_are_checked_at_once_when_the_referee_is_idle(world: World) -> None:
    run = world.submit(simple_graph())
    for name in ("a", "b"):
        world.work(world.join(name))
    assert world.one("SELECT review FROM jobs") == "audit"
    assert world.referee() == 1
    assert world.run_state(run) == "succeeded"
    assert receipts(world)[0].claims.audited


def test_one_established_volunteer_does_not_vouch_for_a_newcomer(world: World) -> None:
    world.submit(simple_graph())
    world.work(world.join("veteran", streak=1000), lie)
    world.work(world.join("fresh"), lie)
    assert world.one("SELECT state FROM jobs") == "review"


def test_newcomers_do_not_wait_for_a_busy_referee(tmp_path: Path) -> None:
    world = World(tmp_path, max_leases_per_newcomer=50)
    run = world.submit(simple_graph(10))
    for name in ("a", "b", "c"):
        world.work(world.join(name))
    states = list(world.node_states(run).values())
    assert states.count("done") == 9, "one task occupies the referee, the others take one more vote instead"
    assert world.one("SELECT count(*) FROM audits WHERE priority >= 1") == 9, "and are checked afterwards"
    world.referee()
    assert world.run_state(run) == "succeeded"
    assert world.one("SELECT count(*) FROM jobs WHERE NOT audited") == 0


def test_an_idle_referee_helps_out_when_no_third_opinion_is_around(world: World) -> None:
    run = world.submit(simple_graph(10))
    for name in ("a", "b"):
        world.work(world.join(name))
    assert world.run_state(run) == "running"
    assert world.referee() == 10
    assert world.run_state(run) == "succeeded"


def test_colluding_newcomers_are_caught(world: World) -> None:
    run = world.submit(simple_graph())
    colluders = [world.join(name) for name in ("m1", "m2")]
    for colluder in colluders:
        world.work(colluder, lie)
    world.referee()
    assert world.run_state(run) == "succeeded"
    (receipt,) = receipts(world)
    assert receipt.outcome == truth(receipt.unit)[0]
    for colluder in colluders:
        assert about(world, colluder, "status_reason") == "returned the same wrong result as another volunteer"


def test_one_household_is_one_opinion(world: World) -> None:
    run = world.submit(simple_graph())
    for name in ("desktop", "laptop"):
        world.work(world.join(name, network="home", streak=100))
    assert world.one("SELECT review FROM jobs") == "audit", "confirmed by the referee instead of stalling"
    world.referee()
    assert world.run_state(run) == "succeeded"


def test_neighbours_get_the_same_task_only_as_a_last_resort(world: World) -> None:
    world.submit(simple_graph(2))
    desktop, laptop = world.join("desktop", network="home"), world.join("laptop", network="home")
    (first,) = world.lease(desktop)
    (second,) = world.lease(laptop)
    assert first.unit != second.unit
    (third,) = world.lease(laptop)
    assert third.unit == first.unit


def test_an_answer_that_is_already_public_is_recomputed_not_voted_on(world: World) -> None:
    """Otherwise three volunteers could "confirm" a wrong answer by reading it in the log."""
    world.submit(simple_graph(verify=quorum(1)))
    world.work(world.join("m", approved=True), lie)
    strict = world.submit(simple_graph(name="strict", verify=quorum(3)))
    assert world.lease(world.join("copycat", approved=True)) == []
    world.referee()
    assert world.run_state(strict) == "succeeded"
    assert receipts(world)[-1].outcome == truth(receipts(world)[-1].unit)[0]


def test_audit_probability_falls_with_trust_and_pool_size(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0.05, probation=3)

    def priority(streak: int, pool: int, approved: int = 0) -> float:
        return world.hub._audit_priority([{"streak": streak, "pool": pool, "approved": approved}])  # type: ignore[list-item]

    assert priority(0, 256) >= 1
    assert priority(3, 256) == 1
    assert priority(30, 256) == pytest.approx(0.1)
    assert priority(3000, 256) == 0.05
    assert priority(3000, 2) >= 1, "with two tasks on offer, colluders can be sure to meet"
    assert priority(0, 256, approved=1) == 0.05


def collusion(world: World, honest_part: Callable[[Unit], bool] = lambda _: False) -> tuple[str, list[Identity]]:
    """Two trusted volunteers falsify a computation of 30 parts and a total."""
    graph = Graph("target")
    kernel = graph.kernel("k", b"kernel")
    parts = [graph.task(f"part{n}", kernel, args=["part", n]) for n in range(30)]
    graph.task("total", kernel, files={f"in/{part.id}": part.stdout for part in parts})
    run = world.submit(graph)
    colluders = [world.join(name, streak=1000) for name in ("m1", "m2")]
    for colluder in colluders:
        world.work(colluder, lambda unit: truth(unit) if honest_part(unit) else lie(unit))
    return run, colluders


def test_colluders_with_a_perfect_past_are_found_and_everything_is_repaired(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0.1, seed=3)
    run, colluders = collusion(world)
    wrong = [receipt for receipt in receipts(world) if receipt.outcome != truth(receipt.unit)[0]]
    assert len(wrong) >= 20, "two trusted colluders do fool a quorum of two, for a while"
    honest = [world.join(name, approved=True) for name in ("alice", "bob")]
    for _ in range(4):
        world.referee()
        for volunteer in honest:
            world.work(volunteer)
    assert all(about(world, colluder, "status") == "suspended" for colluder in colluders)
    assert world.run_state(run) == "succeeded", "a running computation repairs itself"
    for unit, outcome in world.rows("SELECT unit, outcome FROM jobs WHERE state = 'accepted'"):
        assert Outcome.from_json(str(outcome)) == truth(Unit.from_json(str(unit)))[0]
    with world.hub.db.read() as tx:
        assert len(world.hub.log.retracted(tx)) == len(wrong), "and every wrong result stays visible as retracted"


def test_doubt_spreads_to_partners_who_were_not_caught(tmp_path: Path) -> None:
    """A ring that changes partners: catching one pair must expose everybody they ever signed a lie with."""
    world = World(tmp_path, audit_rate=0, idle_audits=True)
    ring = [world.join(f"m{n}", streak=1000) for n in range(4)]
    for number, partner in enumerate(ring[1:]):
        world.submit(simple_graph(name=f"job{number}", args=["ring", number]))
        world.work(ring[0], lie)
        world.work(partner, lie)
    assert len(receipts(world)) == 3
    world.referee(1)  # one lucky audit
    assert [about(world, who, "status") for who in ring].count("suspended") == 2
    assert world.one("SELECT count(*) FROM audits WHERE priority >= 2") == 2
    world.referee(2)
    assert [about(world, who, "status") for who in ring] == ["suspended"] * 4


def test_a_finished_run_is_marked_retracted_and_cheap_to_repeat(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0)
    graph = Graph("g")
    kernel = graph.kernel("k", b"kernel")
    first = graph.task("first", kernel)
    graph.task("second", kernel, files={"in/x": first.stdout})
    graph.task("unrelated", kernel, args=["u"])
    run = world.submit(graph)
    colluders = [world.join(name, approved=True) for name in ("m1", "m2")]
    while world.run_state(run) == "running":
        for colluder in colluders:
            world.work(colluder, lambda unit: lie(unit) if unit.args == [] and not unit.files else truth(unit))
    audit_everything(world)
    assert world.run_state(run) == "retracted"
    again = world.submit(graph)
    assert world.node_states(again) == {"first": "done", "second": "scheduled", "unrelated": "done"}
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    world.referee()
    assert world.run_state(again) == "succeeded"


def test_a_retracted_run_admits_that_there_is_more_than_one_mistake(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0)
    run = world.submit(simple_graph(2))
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
    audit_everything(world)
    assert world.run_state(run) == "retracted"
    detail = world.one("SELECT detail FROM runs")
    assert detail == "log entry 2 and others turned out to be wrong and retracted; submit the graph again"


def audit_everything(world: World) -> None:
    with world.hub.db.write() as tx:
        tx.execute("INSERT INTO audits (job, priority, not_before) SELECT id, 1, 0 FROM jobs WHERE state = 'accepted'")
    world.referee()


def test_mass_disagreement_asks_the_operator_instead_of_expelling_everybody(tmp_path: Path) -> None:
    """If one processor family computed differently, every honest owner of one would look like a colluder."""
    world = World(tmp_path, audit_rate=0, max_overruled_per_day=2)
    others = [world.join(f"arm{n}", streak=100) for n in range(8)]
    for pair in range(4):
        world.submit(simple_graph(name=f"job{pair}", args=["pair", pair]))
        for who in others[2 * pair : 2 * pair + 2]:
            world.work(who, lie)
    assert len(receipts(world)) == 4

    def suspended() -> object:
        return world.one("SELECT count(*) FROM workers WHERE status = 'suspended'")

    audit_everything(world)
    assert (suspended(), world.hub.needs_operator()) == (2, True)
    world.pass_time(7200)
    world.referee(3)
    assert suspended() == 2, "nothing more happens without the operator"
    world.submit(simple_graph(name="dispute"))
    world.work(others[4], lie)
    world.work(others[6])
    world.referee(3)
    world.pass_time(25 * 3600)
    assert world.one("SELECT review FROM jobs ORDER BY id DESC") == "operator"
    assert world.hub.needs_operator(), "a day later nobody was overruled lately, but the dispute is still waiting"
    for expected in (4, 6, 8):
        world.hub.trust_referee()
        world.pass_time(20)
        world.referee()
        assert suspended() == expected


# --- certificates ---------------------------------------------------------------------------------------


def certificate_graph(name: str = "claims", tasks: int = 1) -> Graph:
    graph = Graph(name)
    kernel, checker = graph.kernel("k", b"kernel"), graph.kernel("check", b"checker")
    for index in range(tasks):
        graph.task(f"c{index}", kernel, args=[index], verify=certificate(checker, outputs=["out/fold"]))
    return graph


def fold(energy: int) -> Callable[[Unit], Result]:
    return lambda unit: outcome_with(f"{unit.args}: {energy}".encode(), name="out/fold")


def test_one_checked_certificate_from_an_established_volunteer_is_enough(world: World) -> None:
    run = world.submit(certificate_graph())
    world.work(world.join("alice", streak=9), fold(-9))
    assert world.one("SELECT review FROM jobs") == "check"
    world.referee()
    assert world.run_state(run) == "succeeded"
    (receipt,) = receipts(world)
    assert receipt.outcome.outputs.keys() == {"out/fold"}
    assert (receipt.claims.method, len(receipt.votes)) == ("certificate", 1)


def test_valid_but_lazy_claims_are_caught(tmp_path: Path) -> None:
    """A straight line is a valid fold. Returning it for every seed would quietly cancel the search."""
    world = World(tmp_path, audit_rate=0.2, seed=1)
    world.truth = fold(-9)
    run = world.submit(certificate_graph(tasks=40))
    lazy = world.join("lazy", streak=1000)
    world.work(lazy, fold(0))
    world.referee()
    assert about(world, lazy, "status") == "suspended"
    assert world.run_state(run) == "retracted"
    again = world.submit(certificate_graph(tasks=40))
    world.work(world.join("alice", approved=True), fold(-9))
    world.referee()
    assert world.run_state(again) == "succeeded"
    assert all(receipt.outcome == fold(-9)(receipt.unit)[0].certified(["out/fold"]) for receipt in latest(world))


def latest(world: World) -> list[AcceptEntry]:
    """The receipts that still stand."""
    with world.hub.db.read() as tx:
        gone = set(world.hub.log.retracted(tx))
    return [e for index, e in enumerate(entries(world)) if isinstance(e, AcceptEntry) and index not in gone]


def test_refuted_claims_cost_a_strike_only_once_somebody_succeeds(world: World) -> None:
    run = world.submit(certificate_graph())
    mallory, alice = world.join("mallory"), world.join("alice", approved=True)
    world.work(mallory, fold(-99))
    world.referee(check=lambda _, outcome: False)
    assert about(world, mallory, "rejected") == 0
    world.work(alice, fold(-9))
    world.referee()
    assert world.run_state(run) == "succeeded"
    assert about(world, mallory, "rejected") == 1


def test_false_claims_cannot_kill_a_task(world: World) -> None:
    run = world.submit(certificate_graph())
    world.truth = fold(-8)
    for index in range(2):
        world.work(world.join(f"m{index}"), fold(-99 - index))
        world.referee(1, check=lambda _, outcome: False)
    assert world.one("SELECT review FROM jobs") == "dispute"
    world.referee()
    assert world.run_state(run) == "succeeded", "the hub runs the kernel itself"


def test_a_checker_that_errs_once_costs_an_honest_volunteer_nothing(world: World) -> None:
    """It samples, and refuses the right result under one challenge in many. Somebody else returns the same one, and it is
    accepted. The first volunteer was struck for that, and after three such tasks they were suspended.
    """
    world.truth = fold(-9)
    run = world.submit(certificate_graph())
    first, second = world.join("first"), world.join("second", approved=True)
    world.work(first, fold(-9))
    world.referee(check=lambda *_: False)
    world.work(second, fold(-9))
    world.referee()
    assert world.run_state(run) == "succeeded"
    (receipt,) = receipts(world)
    assert {vote.attestation.worker for vote in receipt.votes} == {first.id, second.id}
    assert receipt.dissent == []
    assert (about(world, first, "accepted"), about(world, first, "rejected")) == (1, 0)


def test_a_claim_that_crashes_its_checker_cannot_kill_a_task(world: World) -> None:
    """Checkers read what strangers wrote. If one overflows its stack over a claim, that says nothing about the task."""
    run = world.submit(certificate_graph())
    world.truth = fold(-8)
    mallory = world.join("mallory")
    world.work(mallory, fold(-99))
    for _ in range(3):
        review = world.hub.next_review("check")
        assert review is not None
        world.hub.review_failed(review, "the kernel recursed deeper than this machine allows")
    assert world.hub.next_review("check") is None
    world.referee()
    assert world.run_state(run) == "succeeded", "the hub runs the kernel itself"
    assert about(world, mallory, "rejected") == 1


def test_certificates_must_not_smuggle_unchecked_outputs(world: World) -> None:
    world.submit(certificate_graph())
    mallory = world.join("mallory")
    (grant,) = world.lease(mallory)
    outcome, outputs = fold(-9)(grant.unit)
    for data in outputs:
        world.hub.uploaded(mallory.id, grant.lease, world.hub.blobs.put(data), len(data))
    with pytest.raises(HubError, match="exactly the certified outputs"):
        world.hub.vote(mallory.id, grant.lease, world.ballot(mallory, grant, outcome))


# --- leases ---------------------------------------------------------------------------------------------


def test_silence_expires_and_waking_up_is_welcome(world: World) -> None:
    world.submit(simple_graph(verify=quorum(1)))
    laptop = world.join("laptop", approved=True)
    (grant,) = world.lease(laptop)
    world.pass_time(80)
    assert world.one("SELECT state FROM leases") == "expired"
    assert world.one("SELECT wanted FROM jobs") == 1
    world.hub.heartbeat(laptop.id, grant.lease)
    assert world.one("SELECT wanted FROM jobs") == 0, "the same volunteer picks up where it left off"
    world.answer(laptop, grant)
    assert (about(world, laptop, "errors"), about(world, laptop, "rejected")) == (0, 0), "closing a laptop is no fault"


@pytest.mark.parametrize("restart", [True, False])
def test_the_hubs_own_absence_expires_nothing(world: World, restart: bool) -> None:
    world.submit(simple_graph())
    world.lease(world.join("alice"))
    world.clock.time += 7200
    if restart:
        world.restart()
    world.hub.tick()
    assert world.one("SELECT state FROM leases") == "active"


def test_results_after_the_decision_earn_nothing(world: World) -> None:
    """The answer is public by then. Paying for it would be paying for copying."""
    world.submit(simple_graph())
    slow, alice, bob = (world.join(name, streak=9) for name in ("slow", "alice", "bob"))
    (grant,) = world.lease(slow)
    world.pass_time(80)
    world.work(alice)
    world.work(bob)
    with pytest.raises(Gone, match="already accepted"):
        world.hub.heartbeat(slow.id, grant.lease)
    with pytest.raises(Gone):
        world.hub.upload_allowance(slow.id, grant.lease, digest_bytes(b"x"))
    with pytest.raises(Gone):
        world.hub.vote(slow.id, grant.lease, world.ballot(slow, grant, truth(grant.unit)[0]))
    assert about(world, slow, "accepted") == 9


def test_votes_from_lapsed_leases_count_but_are_not_independent(world: World) -> None:
    """Otherwise colluders could collect leases on everything, let them lapse, and pick the moment to use them."""
    world.submit(simple_graph())
    m1, m2 = world.join("m1", streak=1000), world.join("m2", streak=1000)
    (g1,), (g2,) = world.lease(m1), world.lease(m2)
    world.pass_time(80)
    world.answer(m1, g1, lie)
    world.answer(m2, g2, lie)
    assert world.one("SELECT review FROM jobs") == "audit"


def test_answers_from_lapsed_leases_are_accepted_but_earn_no_trust(world: World) -> None:
    """Trust is for those who can be relied on. The work itself counts as much as anybody's."""
    world.submit(simple_graph())
    alice, bob = world.join("alice", streak=5), world.join("bob", streak=5)
    (hers,), (his,) = world.lease(alice), world.lease(bob)
    world.pass_time(80)
    world.answer(alice, hers)
    world.answer(bob, his)
    assert world.referee() == 1
    for who in (alice, bob):
        assert (about(world, who, "accepted"), about(world, who, "streak")) == (6, 5)


def test_retrying_a_vote_is_harmless(world: World) -> None:
    world.submit(simple_graph())
    alice = world.join("alice")
    (grant,) = world.lease(alice)
    outcome, outputs = truth(grant.unit)
    world.answer_with(alice, grant, outcome, outputs)
    world.hub.vote(alice.id, grant.lease, world.ballot(alice, grant, outcome))
    assert world.one("SELECT count(*) FROM votes") == 1
    with pytest.raises(Conflict, match="different result"):
        world.hub.vote(alice.id, grant.lease, world.ballot(alice, grant, lie(grant.unit)[0]))


def test_saboteurs_reporting_errors_cannot_kill_a_task(world: World) -> None:
    run = world.submit(simple_graph())
    for index in range(3):
        saboteur = world.join(f"s{index}")
        world.give_up(saboteur, world.lease(saboteur)[0])
    assert world.one("SELECT review FROM jobs") == "dispute"
    world.referee()
    assert world.run_state(run) == "succeeded"


def test_an_impossible_task_fails_once_the_hub_cannot_run_it_either(world: World) -> None:
    run = world.submit(simple_graph())
    for index in range(3):
        volunteer = world.join(f"v{index}")
        world.give_up(volunteer, world.lease(volunteer)[0], "stack_overflow")
    assert world.referee(broken=True) == 3
    assert world.run_state(run) == "failed"
    assert "hub cannot run this task" in str(world.one("SELECT detail FROM nodes"))
    again = world.submit(simple_graph())
    assert world.node_states(again) == {"t0": "scheduled"}, "submitting again starts over instead of failing instantly"
    assert world.one("SELECT wanted FROM jobs") == 2


def test_a_crashing_computer_is_paused_longer_and_longer(world: World) -> None:
    world.submit(simple_graph(20))
    broken = world.join("broken", approved=True)
    pauses = []
    for _ in range(3):
        world.give_up(broken, world.lease(broken)[0])
        reply = world.ask(broken)
        assert reply.leases == []
        pauses.append(reply.retry_after)
        world.pass_time(reply.retry_after)
    assert pauses == [61, 121, 241]
    world.answer(broken, world.lease(broken)[0])
    assert about(world, broken, "errors") == 0


def test_turning_a_task_down_is_no_fault_but_final(world: World) -> None:
    world.submit(simple_graph())
    busy = world.join("busy")
    world.give_up(busy, world.lease(busy)[0], "timeout")
    assert (about(world, busy, "errors"), world.ask(busy).leases) == (0, [])
    world.give_up(alice := world.join("alice"), world.lease(alice)[0], "shutdown")
    assert len(world.lease(alice)) == 1


def test_hoarders_cannot_stall_a_computation(world: World) -> None:
    run = world.submit(simple_graph(limits=Limits(fuel=10**9)))
    hoarders = [world.join(name) for name in ("h1", "h2")]
    grants = [world.lease(hoarder)[0] for hoarder in hoarders]
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)

    def hold(seconds: int) -> None:
        for _ in range(seconds // 20):
            world.pass_time(20)
            for hoarder, grant in zip(hoarders, grants, strict=True):
                world.hub.heartbeat(hoarder.id, grant.lease)

    assert world.lease(alice) == []
    hold(620)
    assert world.work(alice) == 1, "tasks held for suspiciously long are handed out again"
    hold(620)
    assert world.work(bob) == 1
    assert world.run_state(run) == "succeeded"


def test_lease_limits_grow_with_accepted_results(world: World) -> None:
    world.submit(simple_graph(300))
    assert len(world.lease(world.join("new"), 256)) == 2
    assert len(world.lease(world.join("regular", streak=40), 256)) == 14
    assert len(world.lease(world.join("veteran", streak=10_000), 256)) == 64
    assert len(world.lease(world.join("friend", approved=True), 256)) == 64


def test_a_flood_of_newcomers_leaves_work_for_everybody_else(world: World) -> None:
    world.submit(simple_graph(100))
    on_offer = "SELECT count(*) FROM jobs WHERE state = 'open' AND wanted > 0"
    assert sum(len(world.lease(world.join(f"first{n}"), 2)) for n in range(10)) == 20, "a new hub welcomes everybody"
    veteran = world.join("veteran", streak=100)
    flood = [world.join(f"flood{n}") for n in range(150)]
    assert sum(len(world.lease(who, 2)) for who in flood) > 50, "and so does one with plenty of work"
    assert world.one(on_offer) in (62, 63), "which now is no longer the case"
    assert "new volunteers start with a few tasks" in next(iter(world.ask(flood[-1]).waiting))
    assert len(world.lease(veteran, 10)) == 10


def test_one_network_cannot_take_all_places_for_newcomers(world: World) -> None:
    """Otherwise a single prankster could keep a young project from ever getting new volunteers."""
    world.submit(simple_graph(100))
    for index in range(8):
        world.join(f"veteran{index}", streak=100)

    def lease(network: str) -> int:
        return sum(len(world.lease(world.join(f"{network}{n}", network=network), 2)) for n in range(8))

    assert [lease(place) for place in ("first", "second", "third", "fourth", "fifth")] == [4, 2, 1, 1, 0], "of eight"


def test_a_classroom_can_start_together(world: World) -> None:
    """They are all behind one address. It used to be one or two of them, and the others waited for hours."""
    world.submit(simple_graph(300))
    for index in range(4):
        world.join(f"veteran{index}", streak=100)
    pupils = [world.join(f"pupil{n}", network="school") for n in range(40)]
    assert [len(world.lease(pupil, 1)) for pupil in pupils] == [1] * 40
    assert sum(len(world.lease(pupil, 1)) for pupil in pupils) == 24, "64 is the most for one network"


def test_taking_and_returning_tasks_leaves_nothing_behind(world: World) -> None:
    world.submit(simple_graph())
    alice = world.join("alice")
    for _ in range(5):
        (grant,) = world.lease(alice)
        world.give_up(alice, grant, "shutdown")
    assert world.one("SELECT count(*) FROM leases") == 0
    for _ in range(5):  # and then falls asleep every time
        (grant,) = world.lease(alice)
        world.pass_time(61)
    assert world.rows("SELECT state FROM leases ORDER BY issued_at") == [("revoked",), ("expired",)]
    with pytest.raises(NotFound):
        world.hub.heartbeat(alice.id, "0" * 32)


def test_heartbeats_do_not_keep_a_task_for_ever(tmp_path: Path) -> None:
    """A computer that hangs, but still says that it is alive, would hold up a computation until somebody notices."""
    world = World(tmp_path, max_lease_seconds=600, lease_seconds=60, straggler_seconds=10**6)
    world.submit(simple_graph())
    alice, bob, carol = (world.join(name, streak=9) for name in ("alice", "bob", "carol"))
    (stuck,), (_,) = world.lease(alice), world.lease(bob)
    for _ in range(600 // 30):
        world.pass_time(30)
        world.hub.heartbeat(alice.id, stuck.lease)
    assert world.rows("SELECT state FROM leases WHERE id = ?", stuck.lease) == [("active",)]
    world.pass_time(30)
    with pytest.raises(Gone, match="maximum duration"):
        world.hub.heartbeat(alice.id, stuck.lease)
    assert world.rows("SELECT state FROM leases WHERE id = ?", stuck.lease) == [("expired",)]
    assert len(world.lease(carol)) == 1
    world.answer(alice, stuck)
    assert world.one("SELECT count(*) FROM votes") == 1, "her result is welcome all the same"


def test_a_result_for_the_lease_before_the_last_one_still_counts(world: World) -> None:
    """A laptop sleeps, wakes up, asks for more work before its next heartbeat, and is handed the very same task again."""
    world.submit(simple_graph())
    alice = world.join("alice", approved=True)
    (first,) = world.lease(alice)
    world.pass_time(61)
    (second,) = world.lease(alice)
    world.answer(alice, first)
    assert world.one("SELECT count(*) FROM votes") == 1
    world.answer(alice, second)
    assert world.one("SELECT count(*) FROM votes") == 1, "the same result twice is one result"


def test_runs_share_volunteers_fairly(world: World) -> None:
    big, small = world.submit(simple_graph(200, name="big")), world.submit(simple_graph(10, name="small"))
    world.lease(world.join("alice", approved=True), 20)
    shares = dict(world.rows("SELECT j.run, count(*) FROM leases l JOIN jobs j ON j.id = l.job GROUP BY j.run"))
    # Tasks t0 to t9 are the same work in both runs, so they belong to whichever run asked last.
    assert shares == {small: 10, big: 10}


@pytest.mark.parametrize("streak", [0, 20])
def test_somebody_who_sits_on_tasks_does_not_hold_up_a_small_hub(world: World, streak: int) -> None:
    """There are only two volunteers. One takes whatever they get, says every now and then that they are at it, and never is.

    The hub kept hoping that they would do the other tasks as well, and nothing got done, for as long as they liked.
    """
    run = world.submit(simple_graph(6))
    honest, sitter = world.join("honest", streak=20), world.join("sitter", streak=streak)
    held = world.lease(sitter, 64)
    world.work(honest)
    for _ in range(250):
        world.pass_time(20)
        for grant in held:
            with contextlib.suppress(Gone):
                world.hub.heartbeat(sitter.id, grant.lease)
        world.lease(sitter, 64)
        world.ask(honest)
        world.referee(1)
    assert world.run_state(run) == "succeeded"


def test_a_slow_volunteer_has_as_much_time_as_the_fuel_suggests(world: World) -> None:
    """The fast one is done and waits, and the referee has nothing to do. But this is somebody else's task."""
    world.submit(simple_graph(limits=Limits(fuel=2 * 10**12)))  # 2,000 seconds
    fast, slow = world.join("fast", streak=20), world.join("slow", streak=20)
    (task,) = world.lease(slow)
    world.work(fast)
    for _ in range(1900 // 20):
        world.pass_time(20)
        world.hub.heartbeat(slow.id, task.lease)
        world.ask(fast)
        assert world.referee() == 0
    world.answer(slow, task)
    assert about(world, slow, "accepted") == 21


def test_a_task_that_waits_while_everybody_is_busy_is_not_stalled(world: World) -> None:
    """There is no hurry, and with another volunteer's signature its result is worth more than with the hub's word."""
    world.submit(simple_graph(3))
    alice, bob = world.join("alice", streak=20), world.join("bob", streak=20)
    (first, second), (third,) = world.lease(alice, 2), world.lease(bob)
    world.answer(alice, first)
    for _ in range(3600 // 20):
        world.pass_time(20)
        world.hub.heartbeat(alice.id, second.lease)
        world.hub.heartbeat(bob.id, third.lease)
        assert world.referee() == 0
    world.answer(alice, second)
    world.pass_time(20)
    world.hub.heartbeat(bob.id, third.lease)
    assert world.referee(1) == 1, "alice has nothing to do now, and bob does not take what is left"


def test_accounts_that_nobody_uses_any_more_cost_nothing(world: World) -> None:
    """Looking for tasks that nobody can finish went through all accounts for each of them, every second, and held the lock."""
    world.submit(simple_graph(300))
    alice, bob = world.join("alice", approved=True), world.join("bob")
    while world.lease(alice, 64):
        pass
    with world.hub.db.write() as tx:  # everything has one vote and waits for another one
        tx.execute(
            "INSERT INTO votes (job, worker, network, lease, outcome_key, outcome, vote, verdict, lapsed, pool, received_at) "
            "SELECT id, ?, 'n', 'l', 'k', '{}', '{}', 'pending', 0, 1, 0 FROM jobs",
            (alice.id,),
        )
        tx.execute("DELETE FROM leases")
        tx.execute("UPDATE jobs SET wanted = 1, changed_at = 0")

    def effort() -> int:
        """In thousands of steps of the database's machine, which do not depend on how busy this computer is."""
        steps = []
        with world.hub.db.read() as tx:
            tx.set_progress_handler(lambda: steps.append(1) and None, 1000)
            assert world.hub._starving(tx) == [], "bob could do them"
            tx.set_progress_handler(None, 0)
        return len(steps)

    world.lease(bob, 0 + 1)
    before = effort()
    with world.hub.db.write() as tx:
        tx.executemany(
            "INSERT INTO workers (id, name, platform, status, network, created_at, seen_at, memory_bytes) "
            "VALUES (?, 'once', 'other', 'active', '', 0, 1, 8000000000)",
            ((f"ed25519:{number:064x}",) for number in range(3000)),
        )
    assert effort() < before + 100, "three thousand accounts are looked at once, and not three hundred times"


def test_a_lonely_volunteer_gets_the_hub_as_partner(world: World) -> None:
    run = world.submit(simple_graph(3))
    world.work(world.join("only"))
    assert world.run_state(run) == "running"
    world.pass_time(100)
    assert world.referee() == 3
    assert world.run_state(run) == "succeeded"


def test_untouched_work_waits_patiently_for_volunteers(world: World) -> None:
    world.submit(simple_graph())
    world.pass_time(3600)
    assert world.referee() == 0, "a hub does not quietly compute everything itself"


def test_memory_requirements_are_respected_and_explained(world: World) -> None:
    """The hub compared the memory limit alone. Harnesses need room for the compiler and all files, too, so those with little
    memory took one task after the other, downloaded its files, and gave it back.
    """
    graph = Graph("large")
    kernel, data = graph.kernel("k", b"k" * 100_000), b"d" * 300_000
    limits = Limits(memory_bytes=GIB, output_bytes=2**20)
    for name in ("a", "b"):
        graph.task(name, kernel, args=[name], files={"in/x": data, "in/same": data, "in/y": b"y"}, limits=limits)
    world.submit(graph)
    needed = memory_needed(limits, 100_000, 300_001)
    small = world.join("small")
    reply = world.ask(small, memory=needed - 1)
    assert (reply.leases, reply.waiting, reply.drained) == ([], {"needs more memory than you offer": 2}, False)
    assert len(world.lease(small, 5, memory=needed)) == 2


def test_a_crowd_with_nothing_to_do_does_not_swamp_the_hub(world: World) -> None:
    alone = world.join("alone")
    assert world.ask(alone).retry_after == 30, "nothing is running"
    world.submit(simple_graph(1, limits=Limits(memory_bytes=GIB)))
    assert world.ask(alone, memory=1).retry_after == 5
    for index in range(1000):
        world.join(f"idler {index}")
    world.hub.tick()
    assert world.ask(alone, memory=1).retry_after == 50, "a thousand volunteers make 20 requests a second together"
    world.restart()
    assert world.ask(alone, memory=1).retry_after == 50


def test_drained_means_nothing_is_left_to_wait_for(world: World) -> None:
    alice = world.join("alice", approved=True)
    assert world.ask(alice).drained
    world.submit(simple_graph())
    world.work(alice)
    assert not world.ask(alice).drained


# --- memory ---------------------------------------------------------------------------------------------


def test_results_are_reused_across_runs_and_limits(world: World) -> None:
    world.submit(simple_graph(5))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    votes = world.one("SELECT count(*) FROM votes")
    for limits in (Limits(), Limits(fuel=10**13), Limits(output_bytes=2**25), Limits(fuel=1001)):
        assert world.run_state(world.submit(simple_graph(5, limits=limits))) == "succeeded"
    assert world.one("SELECT count(*) FROM votes") == votes
    # Not when the known result might not have fitted, or when the guest could have noticed the difference.
    for limits in (Limits(fuel=1000), Limits(output_bytes=2**20), Limits(memory_bytes=GIB)):
        assert world.run_state(world.submit(simple_graph(5, limits=limits))) == "running"


def test_cancelling_spares_work_that_another_run_needs(world: World) -> None:
    shared, private = world.submit(simple_graph(2)), world.submit(simple_graph(3, name="bigger"))
    alice = world.join("alice", approved=True)
    grants = world.lease(alice, 5)
    with pytest.raises(Forbidden):
        world.hub.cancel(private, Identity.generate().id)
    world.hub.cancel(private, world.scientist.id)
    assert (world.run_state(shared), world.run_state(private)) == ("running", "cancelled")
    alive = []
    for grant in grants:
        try:
            world.hub.heartbeat(alice.id, grant.lease)
            alive.append(grant.unit.args)
        except Gone:
            assert grant.unit.args == ["2"]
    assert sorted(alive) == [["0"], ["1"]]
    assert world.rows("SELECT DISTINCT run FROM jobs WHERE state = 'open'") == [(shared,)]
    with pytest.raises(Conflict, match="the run has ended: cancelled"):
        world.hub.cancel(private)


def test_votes_survive_cancelling_and_resubmitting(world: World) -> None:
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    run = world.submit(simple_graph(3))
    world.work(alice)
    world.hub.cancel(run)
    again = world.submit(simple_graph(3))
    assert world.lease(alice) == [], "alice already did her part"
    world.work(bob)
    assert world.run_state(again) == "succeeded"


# --- hostile input --------------------------------------------------------------------------------------


def test_votes_are_checked_field_by_field(world: World) -> None:
    world.submit(simple_graph(2))
    alice, bob = world.join("alice"), world.join("bob")
    first, second = world.lease(alice, 2)
    outcome, outputs = truth(first.unit)
    other = digest_bytes(b"other")

    def attempt(message: str, result: Outcome = outcome, **changes: object) -> None:
        with pytest.raises(HubError, match=message):
            world.hub.vote(alice.id, first.lease, world.ballot(alice, first, result, **changes))

    attempt("output stdout was not uploaded")
    world.hub.uploaded(alice.id, first.lease, world.hub.blobs.put(outputs[0]), len(outputs[0]))
    attempt("different hub", hub=bob.id)
    attempt("different worker", worker=bob.id)
    attempt("different unit", unit=second.unit.key)
    attempt("different policy", policy=other)
    attempt("different outcome", outcome=other)
    attempt("never had", log=LogView(size=1, root=other))
    attempt("never had", log=LogView(size=99, root=other))
    attempt("more fuel", outcome.model_copy(update={"fuel": first.unit.limits.fuel + 1}))
    attempt(
        "must list stdout and stderr", outcome.model_copy(update={"outputs": {"stdout": outcome.outputs["stdout"]}})
    )
    forged = world.ballot(alice, first, outcome)
    forged = forged.model_copy(update={"vote": forged.vote.model_copy(update={"signature": "A" * 86 + "=="})})
    with pytest.raises(Forbidden, match="signature"):
        world.hub.vote(alice.id, first.lease, forged)
    with pytest.raises(NotFound, match="no such lease"):
        world.hub.vote(bob.id, first.lease, world.ballot(bob, first, outcome))
    assert world.one("SELECT count(*) FROM votes") == 0


def test_one_file_under_many_names_counts_every_time(world: World) -> None:
    world.submit(simple_graph(limits=Limits(output_bytes=1000)))
    mallory = world.join("mallory")
    (grant,) = world.lease(mallory)
    data = b"x" * 900
    world.hub.uploaded(mallory.id, grant.lease, world.hub.blobs.put(data), len(data))
    empty = digest_bytes(b"")
    outputs = {"stdout": empty, "stderr": empty, "out/a": digest_bytes(data), "out/b": digest_bytes(data)}
    bomb = Outcome(status="ok", reason="exit", exit_code=0, fuel=1, outputs=outputs)
    with pytest.raises(HubError, match="larger than the task allows"):
        world.hub.vote(mallory.id, grant.lease, world.ballot(mallory, grant, bomb))


def test_strangers_cannot_submit(world: World) -> None:
    manifest = simple_graph().manifest()
    with pytest.raises(Forbidden, match="csci hub authorize"):
        world.hub.submit(Identity.generate().id, manifest, "A" * 88)
    with pytest.raises(Forbidden, match="not signed"):
        world.hub.submit(world.scientist.id, manifest, "A" * 88)
    with pytest.raises(Conflict, match="not been uploaded"):
        world.submit_manifest(manifest)


def test_tasks_that_this_machine_cannot_run_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The settings allowed 2 GiB on a server with 1 GiB. The system stopped the referee three times, and the run failed."""
    monkeypatch.setattr("csci.hub.state.total_memory", lambda: 2**30)
    world = World(tmp_path)
    assert 500 * 2**20 < world.hub.info().max_memory_bytes < 900 * 2**20 < world.config.referee_memory_bytes
    with pytest.raises(HubError, match=r"this hub can only check tasks of up to \d+"):
        world.submit(simple_graph(limits=Limits(memory_bytes=900 * 2**20)))
    world.submit(simple_graph(limits=Limits(memory_bytes=500 * 2**20)))
    with pytest.raises(
        HubError, match=r"checking task 't0' can take \d+ bytes of memory, and this hub's computer has \d+"
    ):
        world.submit(simple_graph(limits=Limits(memory_bytes=2**20, output_bytes=2**30)))


def test_no_new_computation_when_the_disk_is_nearly_full(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    usage = namedtuple("usage", "free")
    monkeypatch.setattr("shutil.disk_usage", lambda _: usage(-1))
    with pytest.raises(OutOfSpace):
        world.submit(simple_graph())
    assert world.rows("SELECT id FROM runs") == []


def test_descriptions_have_to_fit_into_an_answer(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """Volunteers do not read answers of any size, so a task that takes megabytes to describe would never be done."""
    with pytest.raises(HubError, match=r"task 't0' takes \d+ bytes to describe; put large arguments into files"):
        world.submit(simple_graph(args=["x" * 60_000] * 40))
    world.submit(simple_graph(5))
    assert len(world.lease(world.join("alice", approved=True), 2)) == 2
    monkeypatch.setattr("csci.hub.core.MAX_GRANT_BYTES", 1)
    assert len(world.lease(world.join("bob", approved=True), 2)) == 1


def test_volunteers_are_served_while_a_large_graph_is_being_started(world: World) -> None:
    world.submit(simple_graph(50, name="small", args=["small"]))
    alice = world.join("alice", approved=True)
    manifest_ready, waits = threading.Event(), []

    def submit() -> None:
        graph = simple_graph(4000, name="large", args=["large"])
        manifest_ready.set()
        world.submit(graph)

    scientist = threading.Thread(target=submit)
    scientist.start()
    manifest_ready.wait(60)
    while scientist.is_alive():
        started = time.monotonic()
        world.hub.heartbeat(alice.id, world.lease(alice, 1)[0].lease) if len(waits) < 50 else world.hub.tick()
        waits.append(time.monotonic() - started)
        time.sleep(0.005)
    scientist.join()
    assert world.one("SELECT count(*) FROM nodes WHERE state = 'scheduled'") == 4050
    assert len(waits) > 10
    assert sorted(waits)[len(waits) // 2] < 0.5, "most requests take no longer than a portion of the graph"


def test_a_graph_that_was_only_half_started_when_the_hub_died(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("csci.hub.graphs.START_BATCH", 10)
    portions = iter(range(3))
    monkeypatch.setattr("csci.hub.graphs.time.sleep", lambda _: next(portions))  # and then: power cut
    with pytest.raises(StopIteration):
        world.submit(simple_graph(100))
    monkeypatch.undo()
    states = "SELECT count(*) FILTER (WHERE state = 'scheduled'), count(*) FILTER (WHERE state = 'waiting') FROM nodes"
    assert world.rows(states) == [(40, 60)]
    world.restart()
    assert world.rows(states) == [(100, 0)]
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    assert world.rows("SELECT state FROM runs") == [("succeeded",)]


def test_a_task_that_many_others_wait_for(world: World) -> None:
    """Releasing 40,000 tasks in one go took ten seconds, during which nobody else could get a task or hand in a result."""
    graph = Graph("fan")
    kernel = graph.kernel("k", b"kernel")
    root = graph.task("root", kernel)
    for index in range(3 * START_BATCH):
        graph.task(f"t{index}", kernel, args=[index], files={"in/x": root.stdout}, verify=quorum(1))
    run = world.submit(graph)
    for name in ("alice", "bob"):
        world.answer(world.join(name, approved=True), world.lease(world.join(name))[0])
    waiting = "SELECT count(*) FROM nodes WHERE state = 'waiting'"
    assert world.one(waiting) == 2 * START_BATCH, "some are handed out at once"
    world.hub.tick()
    assert world.one(waiting) == 0
    assert world.work(world.join("alice")) == 3 * START_BATCH
    assert world.run_state(run) == "succeeded"


def test_a_long_chain_of_known_results_is_followed_in_portions(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    graph = Graph("chain")
    kernel = graph.kernel("k", b"kernel")
    last = graph.task("t0", kernel)
    for index in range(1, 30):
        last = graph.task(f"t{index}", kernel, files={"in/x": last.stdout})
    first = world.submit(graph)
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    while world.run_state(first) == "running":
        world.work(alice)
        world.work(bob)
    monkeypatch.setattr("csci.hub.graphs.START_BATCH", 7)
    assert world.run_state(world.submit(graph)) == "succeeded"


@pytest.mark.skipif(sys.platform != "linux", reason="counts open files the Linux way")
def test_a_hub_that_refuses_to_open_leaves_no_file_open(world: World) -> None:
    def open_files() -> list[Path]:
        found = []
        for entry in list(Path("/proc/self/fd").iterdir()):
            with contextlib.suppress(FileNotFoundError):  # the one for reading this very directory
                found.append(entry.readlink())
        return [path for path in found if path.is_relative_to(world.root)]

    world.submit(simple_graph())
    with world.hub.db.write() as tx:
        tx.execute("UPDATE jobs SET unit = json_set(unit, '$.runtime', 'csci-wasm-0')")
    assert open_files() != []
    world.hub.close()
    with pytest.raises(Conflict, match="was started under another runtime"):
        world.open()
    assert open_files() == []


def test_ids_of_runs_can_be_part_of_a_signed_path(world: World) -> None:
    assert world.submit(simple_graph(name="v1.2")) == "v1-2-1"


def test_graphs_the_hub_could_never_check_are_refused(world: World) -> None:
    with pytest.raises(HubError, match="can only check"):
        world.submit(simple_graph(limits=Limits(memory_bytes=3 * GIB)))
    with pytest.raises(HubError, match="smaller tasks"):
        world.submit(simple_graph(limits=Limits(fuel=10**14)))


def test_registration_flood_from_one_network(world: World) -> None:
    def register(index: int, network: str) -> None:
        identity = Identity.from_seed(index.to_bytes(32, "big"))
        world.hub.register(identity.id, RegisterRequest(name="x", platform="other"), network)

    for index in range(100):
        register(index, "cafe")
    with pytest.raises(TooMany):
        register(100, "cafe")
    register(5, "cafe")  # already known
    register(101, "office")


def test_approval_only_hubs(tmp_path: Path) -> None:
    world = World(tmp_path, registration="approved")
    world.submit(simple_graph())
    alice = world.join("alice")
    assert world.lease(alice) == []
    world.hub.approve(alice.id)
    assert len(world.lease(alice)) == 1


def test_network_labels(world: World) -> None:
    label = world.hub.network_of
    assert label("8.8.8.8") == label("8.8.8.200") == label("::ffff:8.8.8.1") != label("8.8.9.8")
    assert label("2606:4700:1:2::1") == label("2606:4700:1:ffff::9") != label("2606:4700:2::1")
    assert "8.8" not in label("8.8.8.8")
    # In a private network every computer is itself; behind a forgotten proxy, everybody is the proxy.
    assert label("192.168.1.5") != label("192.168.1.6")
    assert label("127.0.0.1") == label("127.0.0.1")


def test_replayed_requests(world: World) -> None:
    now = int(world.clock.time)
    world.hub.remember_nonce("id", "n1", now + 300)
    with pytest.raises(Conflict, match="already received"):
        world.hub.remember_nonce("id", "n1", now + 300)
    world.hub.remember_nonce("other", "n1", now + 300)
    world.pass_time(320)
    assert world.one("SELECT count(*) FROM nonces") == 0


def test_retraction_entries_can_be_checked_by_anyone(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0)
    world.submit(simple_graph())
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
    audit_everything(world)
    log = entries(world)
    (retraction,) = (entry for entry in log if isinstance(entry, RetractEntry))
    wrong = log[retraction.index]
    assert isinstance(wrong, AcceptEntry)
    assert retraction.outcome == truth(wrong.unit)[0] != wrong.outcome


def test_what_a_wrong_failure_kept_from_starting_is_computed_after_all(tmp_path: Path) -> None:
    """While the hub's computer had problems, volunteers said that a task fails. An audit found out later that it works, but
    everything that needs its result stayed out of reach.
    """

    def crash(_: Unit) -> Result:
        empty = digest_bytes(b"")
        streams = {"stdout": empty, "stderr": empty}
        return Outcome(status="failed", reason="exit", exit_code=1, fuel=10, outputs=streams), []

    world = World(tmp_path, audit_rate=0)
    graph = Graph("chain")
    kernel = graph.kernel("k", b"kernel")
    first = graph.task("first", kernel, args=["first"])
    second = graph.task("second", kernel, files={"in/x": first.stdout})
    graph.task("third", kernel, files={"in/x": second.stdout})
    graph.task("unrelated", kernel, args=["unrelated"])
    run = world.submit(graph)
    for name in ("mallory", "marvin"):
        who = world.join(name, approved=True)
        for grant in world.lease(who, 2):
            if grant.unit.args == ["first"]:
                world.answer(who, grant, crash)
    world.referee(3, broken=True)
    assert world.node_states(run) == {
        "first": "failed",
        "second": "skipped",
        "third": "skipped",
        "unrelated": "scheduled",
    }
    audit_everything(world)
    assert world.node_states(run) == {
        "first": "done",
        "second": "scheduled",
        "third": "waiting",
        "unrelated": "scheduled",
    }
    while world.run_state(run) == "running":
        for name in ("alice", "bob"):
            world.work(world.people.get(name) or world.join(name, approved=True))
    assert world.run_state(run) == "succeeded"


@pytest.mark.parametrize("steps", [2, 3, 5])
def test_an_iteration_that_only_seemed_to_have_converged(tmp_path: Path, steps: int) -> None:
    """Somebody claims that a step changes nothing. Then every further step is the same work, and has the same false result.

    With the right one, each of them is another task again. The run waited for ever, or the retraction failed.
    """

    def lazy(unit: Unit) -> Result:
        return outcome_with(b"state") if unit.args == ["step"] else truth(unit)

    world = World(tmp_path, audit_rate=0, idle_audits=True)
    graph = Graph("iteration")
    kernel = graph.kernel("k", b"kernel")
    state: Output | bytes = b"state"
    for number in range(steps):
        step = graph.task(f"step-{number}", kernel, args=["step"], files={"in/state": state}, verify=quorum(1))
        state = step.stdout
    graph.task("after", kernel, args=["after"], files={"in/state": state}, verify=quorum(1))
    run = world.submit(graph)
    liar = world.join("liar", streak=9)
    world.answer(liar, world.lease(liar)[0], lazy)
    assert world.node_states(run) == {**{f"step-{n}": "done" for n in range(steps)}, "after": "scheduled"}
    assert world.referee(1) == 1
    assert world.one("SELECT count(*) FROM retracted") == 1
    assert world.node_states(run)["step-1"] == "scheduled"
    assert world.work(world.join("honest", streak=9)) == steps
    assert world.run_state(run) == "succeeded"
    assert world.one("SELECT count(DISTINCT job) FROM nodes WHERE run = ?", run) == steps + 1


def test_a_cancelled_task_whose_answer_was_published_in_the_meantime(world: World) -> None:
    """Volunteers could only copy it. So the hub computes it itself, and asks nobody."""
    cancelled = world.submit(simple_graph(verify=quorum(3)))
    world.hub.cancel(cancelled, world.scientist.id)
    world.submit(simple_graph(name="same-work", verify=quorum(2)))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    again = world.submit(simple_graph(verify=quorum(3)))
    assert world.lease(world.join("carol")) == []
    assert world.referee() == 1
    assert world.run_state(again) == "succeeded"


def test_liars_do_not_vouch_for_each_other(world: World) -> None:
    """Three volunteers agreed on a result, so without one of them there is still a quorum. Without two there is not."""
    keep_busy = world.submit(simple_graph(name="busy"))
    for name in ("x", "y"):
        world.work(world.join(name))
    assert world.one("SELECT review FROM jobs WHERE run = ?", keep_busy) == "audit", "and the referee does not come"
    agreed = world.submit(simple_graph(name="agreed", args=["agreed"]))
    m1, m2, honest = (world.join(name) for name in ("m1", "m2", "honest"))
    for who in (m1, m2, honest):
        assert world.work(who) == 1
    job, state = world.rows("SELECT id, state FROM jobs WHERE run = ?", agreed)[0]
    assert state == "accepted"
    before = world.one("SELECT priority FROM audits WHERE job = ?", job)

    world.submit(simple_graph(name="lie", args=["lie"]))
    for who in (m1, m2):
        world.work(who, lie)
    world.work(world.join("another"))
    waiting = [row[0] for row in world.rows("SELECT id FROM jobs WHERE state = 'review' AND review = 'audit'")]
    review = world.hub.next_review("execute", waiting)
    assert review is not None
    assert review.kind == "dispute"
    assert world.hub.unit_executed(review, truth(review.unit)[0], reproduced=True)
    assert [about(world, who, "proven_wrong") for who in (m1, m2, honest)] == [1, 1, 0]
    assert world.one("SELECT priority FROM audits WHERE job = ?", job) == DOUBTFUL
    assert before == 1, "it was only owed until then"


def test_nobody_is_overruled_by_a_vote_the_referee_had_not_seen(world: World) -> None:
    """When it began, everybody agreed. Now it would contradict somebody, so it has to make sure of its result first."""
    world.submit(simple_graph())
    late = world.join("late")
    (grant,) = world.lease(late)
    world.pass_time(120)
    for name in ("alice", "bob"):
        world.work(world.join(name))
    review = world.hub.next_review("execute")
    assert review is not None
    assert review.kind == "audit"
    outcome, _ = truth(review.unit)
    world.answer(late, grant, lie)
    assert not world.hub.unit_executed(review, outcome, reproduced=False)
    assert world.one("SELECT state FROM jobs") == "review"
    assert world.hub.unit_executed(review, outcome, reproduced=True)
    assert about(world, late, "rejected") == 1


def test_idle_audits_do_not_loop_while_the_operator_is_away(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0, idle_audits=True, max_overruled_per_day=1)
    for pair in (("m1", "m2"), ("m3", "m4")):
        world.submit(simple_graph(name=pair[0], args=pair))
        for name in pair:
            world.work(world.join(name, streak=100), lie)
    assert world.referee(100) == 2, "one retraction, and one result to look at again when somebody has decided"
    world.hub.trust_referee()
    world.referee(100)
    assert world.one("SELECT count(*) FROM workers WHERE proven_wrong") == 4


# --- what is stored ----------------------------------------------------------------------------------------


def aged(world: World, data: bytes) -> str:
    """A file that has been lying around for long."""
    digest = world.hub.blobs.put(data)
    os.utime(world.hub.blobs.path(digest), (0, 0))
    return digest


@pytest.mark.parametrize(("reason", "deleted"), [("shutdown", 1), ("declined", 1), ("crashed", 1), (None, 0)])
def test_uploads_for_tasks_that_were_given_back_are_deleted(world: World, reason: str | None, deleted: int) -> None:
    world.submit(simple_graph())
    alice = world.join("alice")
    (grant,) = world.lease(alice)
    world.hub.uploaded(alice.id, grant.lease, aged(world, b"half a result"), 13)
    if reason is not None:
        world.give_up(alice, grant, reason)
    assert world.hub.collect_garbage() == deleted
    assert world.one("SELECT count(*) FROM uploads") == 1 - deleted


def test_leases_are_forgotten_when_nobody_can_use_them_any_more(world: World) -> None:
    done = world.submit(simple_graph(3))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    going = world.submit(simple_graph(2, name="going", args=["going"]))
    sleeper = world.join("sleeper", approved=True)
    grants = world.lease(sleeper, 2)
    assert (world.run_state(done), world.run_state(going)) == ("succeeded", "running")
    assert world.one("SELECT count(*) FROM leases") == 8
    world.hub.collect_garbage()
    assert world.one("SELECT count(*) FROM leases") == 8, "a repeated request may still be on its way"
    world.pass_time(3700)
    world.hub.collect_garbage()
    assert world.rows("SELECT state FROM leases") == [("expired",)] * 2
    world.answer(sleeper, grants[0])
    world.pass_time(24 * 3600)
    world.hub.collect_garbage()
    assert world.rows("SELECT state FROM leases") == [("voted",)], "its task is still waiting for somebody else"
    with pytest.raises(NotFound, match="no such lease"):
        world.answer(sleeper, grants[1])


def test_who_uploaded_a_public_file_is_forgotten(world: World) -> None:
    world.submit(simple_graph())
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    assert world.one("SELECT count(*) FROM uploads") == 2
    assert world.hub.collect_garbage() == 0
    assert world.one("SELECT count(*) FROM uploads") == world.one("SELECT count(*) FROM supplies") == 0


def test_a_graph_cannot_reveal_an_undecided_result(world: World) -> None:
    """Somebody who guesses a result could otherwise name it as an input, and learn from the answer that it is here."""
    world.submit(simple_graph())
    alice = world.join("alice")
    (grant,) = world.lease(alice)
    world.answer(alice, grant)
    guess = output_of(grant.unit)
    assert digest_bytes(guess) in world.hub.blobs
    graph = Graph("spy")
    graph.task("t", graph.kernel("k", b"kernel"), files={"in/guess": guess})
    with pytest.raises(Conflict, match="1 files have not been uploaded yet"):
        world.submit_manifest(graph.manifest())
    assert world.one("SELECT count(*) FROM public_blobs WHERE digest = ?", digest_bytes(guess)) == 0
    world.submit(graph)
    assert world.one("SELECT count(*) FROM public_blobs WHERE digest = ?", digest_bytes(guess)) == 1


def make_all_files_old(world: World) -> None:
    for digest in list(world.hub.blobs):
        os.utime(world.hub.blobs.path(digest), (0, 0))


def test_garbage_collection_keeps_what_matters(world: World) -> None:
    world.submit(simple_graph())
    mallory, alice = world.join("mallory", approved=True), world.join("alice", approved=True)
    world.work(mallory, lie)
    junk = world.hub.blobs.put(b"abandoned upload")
    make_all_files_old(world)
    assert world.hub.collect_garbage() == 1
    assert junk not in world.hub.blobs
    world.work(alice)
    world.referee()
    make_all_files_old(world)
    assert world.hub.collect_garbage() == 1, "the rejected answer"
    for (digest,) in world.rows("SELECT digest FROM public_blobs"):
        assert str(digest) in world.hub.blobs


def test_uploads_of_a_computer_that_fell_asleep_are_kept(world: World) -> None:
    """It has uploaded its outputs and not handed in the result. It may still do that, and does not upload them again."""
    world.submit(simple_graph())
    alice = world.join("alice")
    (grant,) = world.lease(alice)
    outcome, outputs = truth(grant.unit)
    for data in outputs:
        world.hub.uploaded(alice.id, grant.lease, world.hub.blobs.put(data), len(data))
    world.pass_time(100)
    assert world.one("SELECT state FROM leases") == "expired"
    make_all_files_old(world)
    assert world.hub.collect_garbage() == 0
    world.hub.vote(alice.id, grant.lease, world.ballot(alice, grant, outcome))


@pytest.mark.parametrize(("durable", "level"), [(True, 2), (False, 0)])
def test_what_a_hub_has_signed_survives_a_power_cut(tmp_path: Path, durable: bool, level: int) -> None:
    """Nobody can pull the plug in a test. But this is the setting that makes SQLite wait for the disk."""
    Hub.create(tmp_path / "hub", "Test hub")
    hub = Hub(tmp_path / "hub", durable=durable)
    try:
        with hub.db.write() as tx:
            assert tx.execute("PRAGMA synchronous").fetchone()[0] == level
    finally:
        hub.close()
