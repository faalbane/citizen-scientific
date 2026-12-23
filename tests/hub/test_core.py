"""Named scenarios for the hub's decisions. Each test tells one story."""

from __future__ import annotations

from pathlib import Path

import pytest

from csci import Graph, Limits, certificate, quorum
from csci.canonical import digest_bytes
from csci.evidence import AcceptEntry, LogView, RetractEntry
from csci.hub.core import (
    Conflict,
    Forbidden,
    Gone,
    HubError,
    NotFound,
    TooMany,
    max_votes,
    votes_needed,
)
from csci.identity import Identity
from csci.model import Outcome, Unit
from csci.protocol import RegisterRequest
from tests.hub.world import GIB, World, outcome_with, output_of, simple_graph, truth

HOME, OFFICE, CAFE = "home", "office", "cafe"


def lie(unit: Unit) -> tuple[Outcome, list[bytes]]:
    return outcome_with(b"lie about " + output_of(unit))


def another_lie(unit: Unit) -> tuple[Outcome, list[bytes]]:
    return outcome_with(b"different lie about " + output_of(unit))


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path, audit_rate=0)


def accepted_entries(world: World) -> list[AcceptEntry]:
    with world.hub.db.read() as tx:
        entries = [world.hub.log.entry(tx, index) for index in range(world.hub.log.size(tx))]
    return [entry for entry in entries if isinstance(entry, AcceptEntry)]


# --- agreement ------------------------------------------------------------------------------------------


def test_votes_needed() -> None:
    assert votes_needed(2, 0, 0) == 2
    assert votes_needed(2, 1, 0) == 1
    assert votes_needed(2, 2, 0) == 0
    assert votes_needed(2, 1, 1) == 1
    assert votes_needed(2, 2, 1) == 0
    assert votes_needed(2, 2, 2) == 1, "a quorum must also outweigh everybody who disagrees"
    assert votes_needed(3, 1, 4) == 4


def test_two_established_volunteers_agree(world: World) -> None:
    run = world.submit(simple_graph())
    alice, bob = world.join("alice", approved=True), world.join("bob")
    assert world.work(alice) == 1
    assert world.run_state(run) == "running", "one opinion is never enough"
    assert world.work(bob) == 1
    assert world.run_state(run) == "succeeded"
    (entry,) = accepted_entries(world)
    assert {vote.attestation.worker for vote in entry.votes} == {alice.id, bob.id}
    assert all(vote.is_valid() for vote in entry.votes)
    assert entry.claims.method == "quorum"


def test_a_lone_liar_is_outvoted(world: World) -> None:
    run = world.submit(simple_graph())
    mallory, alice, bob = (world.join(name, approved=True) for name in ("mallory", "alice", "bob"))
    world.work(mallory, lie)
    world.work(alice)
    assert world.run_state(run) == "running", "a disagreement asks for more votes"
    world.work(bob)
    assert world.run_state(run) == "succeeded"
    (entry,) = accepted_entries(world)
    assert [vote.attestation.worker for vote in entry.dissent] == [mallory.id]
    assert world.one("SELECT rejected FROM workers WHERE id = ?", mallory.id) == 1
    assert world.one("SELECT status FROM workers WHERE id = ?", mallory.id) == "active", "one mismatch may be a glitch"


def test_repeated_mismatches_suspend(world: World) -> None:
    world.submit(simple_graph(3))
    mallory, alice, bob = (world.join(name, approved=True) for name in ("mallory", "alice", "bob"))
    world.work(mallory, lie)
    world.work(alice)
    world.work(bob)
    assert world.one("SELECT status FROM workers WHERE id = ?", mallory.id) == "suspended"
    with pytest.raises(Forbidden, match="csci doctor"):
        world.lease(mallory)
    world.hub.reinstate(mallory.id)
    assert world.lease(mallory) == []


def test_hopeless_disagreement_goes_to_the_referee(world: World) -> None:
    run = world.submit(simple_graph())
    liars = 0
    while world.one("SELECT state FROM jobs") == "open":
        liars += 1
        world.work(world.join(f"liar{liars}", approved=True), lambda unit, n=liars: outcome_with(f"{n}".encode()))
    # After five different answers the best case would be a majority of the ninth vote, beyond the limit of eight.
    assert (liars, max_votes(2)) == (5, 8)
    assert world.referee() == 1
    assert world.run_state(run) == "succeeded"
    (entry,) = accepted_entries(world)
    assert (entry.claims.method, entry.votes, len(entry.dissent)) == ("audit", [], 5)


def test_deterministic_failure_is_a_result(world: World) -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", b"kernel")
    bad = graph.task("bad", kernel, args=["fail"])
    graph.task("after", kernel, files={"in/x": bad.stdout})
    graph.task("elsewhere", kernel)
    run = world.submit(graph)
    alice, bob = world.join("alice", approved=True), world.join("bob")
    world.work(alice)
    world.work(bob)
    assert world.node_states(run) == {"bad": "failed", "after": "skipped", "elsewhere": "done"}
    assert world.run_state(run) == "failed"
    assert world.one("SELECT accepted FROM workers WHERE id = ?", alice.id) == 2, "reporting a failure is honest work"


# --- trust ----------------------------------------------------------------------------------------------


def test_newcomers_are_double_checked_at_once_when_the_referee_is_idle(world: World) -> None:
    run = world.submit(simple_graph())
    for name in ("a", "b"):
        world.work(world.join(name))
    assert world.run_state(run) == "running"
    assert world.referee() == 1
    assert world.run_state(run) == "succeeded"
    assert accepted_entries(world)[0].claims.audited


def test_newcomers_do_not_wait_for_a_busy_referee(tmp_path: Path) -> None:
    world = World(tmp_path)
    run = world.submit(simple_graph(10))
    for name in ("a", "b", "c"):
        world.work(world.join(name))
    states = list(world.node_states(run).values())
    assert states.count("done") == 9, "one job occupies the referee, the others ask for one more vote instead"
    assert world.one("SELECT count(*) FROM audits WHERE priority >= 1") == 9, "and are checked afterwards"
    world.referee()
    assert world.run_state(run) == "succeeded"
    assert world.one("SELECT count(*) FROM jobs WHERE audited = 0") == 0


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
    (entry,) = accepted_entries(world)
    assert entry.outcome == truth(entry.unit)[0]
    for colluder in colluders:
        reason = world.one("SELECT status_reason FROM workers WHERE id = ?", colluder.id)
        assert reason == "returned the same wrong result as another volunteer"


def test_one_household_is_one_opinion(world: World) -> None:
    run = world.submit(simple_graph())
    desktop, laptop = world.join("desktop", approved=True), world.join("laptop", approved=True)
    world.work(desktop, network=HOME)
    world.work(laptop, network=HOME)
    assert world.run_state(run) == "running"
    assert world.one("SELECT review FROM jobs") == "audit", "same network: confirmed by the referee, not stalled"
    world.referee()
    assert world.run_state(run) == "succeeded"


def test_neighbours_get_the_same_task_only_as_a_last_resort(world: World) -> None:
    world.submit(simple_graph(2))
    desktop, laptop = world.join("desktop"), world.join("laptop")
    (first,) = world.lease(desktop, network=HOME)
    (second,) = world.lease(laptop, network=HOME)
    assert first.unit != second.unit
    (third,) = world.lease(laptop, network=HOME)
    assert third.unit == first.unit


def test_established_colluders_are_found_by_audits_and_everything_is_repaired(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0.2, seed=3)
    # Earn trust honestly first.
    world.submit(simple_graph(40, name="warmup"))
    colluders = [world.join(name) for name in ("m1", "m2")]
    for colluder in colluders:
        world.work(colluder)
    world.referee()
    # Then betray it, on a graph with something downstream.
    graph = Graph("target")
    kernel = graph.kernel("k", b"kernel")
    parts = [graph.task(f"part{n}", kernel, args=["part", n]) for n in range(30)]
    graph.task("total", kernel, files={f"in/{part.id}": part.stdout for part in parts})
    run = world.submit(graph)
    for colluder in colluders:
        world.work(colluder, lie)
    wrong = [entry for entry in accepted_entries(world) if entry.outcome != truth(entry.unit)[0]]
    assert len(wrong) >= 30, "two trusted colluders can fool a quorum of two"
    honest = [world.join(name, approved=True) for name in ("alice", "bob")]
    for _ in range(5):
        world.referee()
        for volunteer in honest:
            world.work(volunteer)
    assert all(world.one("SELECT status FROM workers WHERE id = ?", c.id) == "suspended" for c in colluders)
    assert world.run_state(run) == "succeeded", "a running computation repairs itself"
    for unit, outcome in world.rows("SELECT unit, outcome FROM jobs WHERE state = 'accepted'"):
        assert Outcome.from_json(str(outcome)) == truth(Unit.from_json(str(unit)))[0]
    with world.hub.db.read() as tx:
        assert len(world.hub.log.retracted(tx)) >= 30, "and every wrong result stays visible as retracted"


def test_a_finished_run_is_marked_retracted_and_cheap_to_repeat(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=1)
    graph = Graph("g")
    kernel = graph.kernel("k", b"kernel")
    first = graph.task("first", kernel)
    graph.task("second", kernel, files={"in/x": first.stdout})
    graph.task("unrelated", kernel, args=["u"])
    run = world.submit(graph)
    m1, m2 = world.join("m1", approved=True), world.join("m2", approved=True)
    for colluder in (m1, m2):
        world.work(colluder, lambda unit: lie(unit) if unit.args == [] and not unit.files else truth(unit))
    for colluder in (m1, m2):
        world.work(colluder)
    assert world.run_state(run) == "succeeded"
    world.referee()
    assert world.run_state(run) == "retracted"
    again = world.submit(graph)
    assert world.node_states(again) == {"first": "done", "second": "scheduled", "unrelated": "done"}
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    world.referee()
    assert world.run_state(again) == "succeeded"


def test_an_answer_that_is_already_public_must_be_recomputed(world: World) -> None:
    """Otherwise three volunteers could "confirm" a wrong answer by reading it in the log."""
    world.submit(simple_graph(verify=quorum(1)))
    world.work(world.join("m", approved=True), lie)
    strict = world.submit(simple_graph(name="strict", verify=quorum(3)))
    for name in ("copy1", "copy2", "copy3"):
        world.work(world.join(name, approved=True), lie)
    assert world.run_state(strict) == "running"
    world.referee()
    assert accepted_entries(world)[-1].outcome == truth(accepted_entries(world)[-1].unit)[0]


def test_audit_probability_falls_with_trust_and_pool_size(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0.05, probation=3)

    def priority(accepted: int, pool: int, approved: int = 0) -> float:
        return world.hub._audit_priority([{"accepted": accepted, "pool": pool, "approved": approved}])  # type: ignore[list-item]

    assert priority(0, 256) >= 1
    assert priority(3, 256) == 1
    assert priority(30, 256) == pytest.approx(0.1)
    assert priority(3000, 256) == 0.05
    assert priority(3000, 2) >= 1, "with two tasks on offer, colluders can be sure to meet"
    assert priority(0, 256, approved=1) == 0.05


# --- certificates ---------------------------------------------------------------------------------------


def certificate_graph(name: str = "claims", tasks: int = 1) -> Graph:
    graph = Graph(name)
    kernel, checker = graph.kernel("k", b"kernel"), graph.kernel("check", b"checker")
    for index in range(tasks):
        graph.task(f"c{index}", kernel, args=[index], verify=certificate(checker, outputs=["out/fold"]))
    return graph


def fold(energy: int):  # type: ignore[no-untyped-def]
    return lambda unit: outcome_with(f"{unit.args}: {energy}".encode(), name="out/fold")


def test_one_valid_certificate_is_enough(world: World) -> None:
    run = world.submit(certificate_graph())
    alice = world.join("alice")
    world.work(alice, fold(-9))
    assert world.one("SELECT review FROM jobs") == "check"
    world.referee()
    assert world.run_state(run) == "succeeded"
    (entry,) = accepted_entries(world)
    assert entry.outcome.outputs.keys() == {"out/fold"}
    assert entry.challenge is not None
    assert world.one("SELECT count(*) FROM audits") == 0, "a better answer than the kernel's own is not cheating"


def test_refuted_claims_cost_strikes_only_once_somebody_succeeds(world: World) -> None:
    run = world.submit(certificate_graph())
    mallory, alice = world.join("mallory"), world.join("alice")
    world.work(mallory, fold(-99))
    world.referee(check=lambda _, outcome: False)
    assert world.one("SELECT rejected FROM workers WHERE id = ?", mallory.id) == 0
    world.work(alice, fold(-9))
    world.referee()
    assert world.run_state(run) == "succeeded"
    assert world.one("SELECT rejected FROM workers WHERE id = ?", mallory.id) == 1


def test_flood_of_false_claims_cannot_kill_a_task(world: World) -> None:
    run = world.submit(certificate_graph())
    world.truth = fold(-8)
    for index in range(5):
        world.work(world.join(f"m{index}"), fold(-99))
        world.referee(1, check=lambda _, outcome: False)
    assert world.one("SELECT review FROM jobs") == "stuck"
    world.referee()
    assert world.run_state(run) == "succeeded", "the hub runs the kernel itself"


def test_certificates_must_not_smuggle_unchecked_outputs(world: World) -> None:
    world.submit(certificate_graph())
    mallory = world.join("mallory")
    (grant,) = world.lease(mallory)
    outcome, outputs = fold(-9)(grant.unit)
    for data in outputs:
        world.hub.uploaded(grant.lease, world.hub.blobs.put(data), len(data))
    with pytest.raises(HubError, match="exactly the certified outputs"):
        world.hub.vote(mallory.id, grant.lease, world.ballot(mallory, grant, outcome))


def test_a_failing_search_needs_agreement(world: World) -> None:
    run = world.submit(certificate_graph())
    failed = Outcome(
        status="failed",
        reason="out_of_fuel",
        exit_code=None,
        fuel=1,
        outputs=dict.fromkeys(("stdout", "stderr"), digest_bytes(b"")),
    )
    for name in ("a", "b"):
        world.work(world.join(name, approved=True), lambda unit: (failed, []))
    assert world.node_states(run) == {"c0": "failed"}


# --- leases ---------------------------------------------------------------------------------------------


def test_silence_expires_and_waking_up_is_welcome(world: World) -> None:
    world.submit(simple_graph(verify=quorum(1)))
    laptop = world.join("laptop", approved=True)
    (grant,) = world.lease(laptop)
    world.pass_time(61)
    assert world.one("SELECT state FROM leases") == "expired"
    assert world.one("SELECT wanted FROM jobs") == 1
    world.hub.heartbeat(laptop.id, grant.lease)
    assert world.one("SELECT wanted FROM jobs") == 0, "the same volunteer picks up where it left off"
    world.answer(laptop, grant)
    assert world.one("SELECT errors FROM workers") == 0, "closing a laptop is not a fault"


def test_late_results_still_count_for_the_volunteer(world: World) -> None:
    world.submit(simple_graph())
    slow, alice, bob = (world.join(name, approved=True) for name in ("slow", "alice", "bob"))
    (grant,) = world.lease(slow)
    world.pass_time(61)
    world.work(alice)
    world.work(bob)
    with pytest.raises(Gone, match="already accepted"):
        world.hub.heartbeat(slow.id, grant.lease)
    with pytest.raises(Gone):
        world.hub.upload_allowance(slow.id, grant.lease, digest_bytes(b"x"))
    outcome, _ = truth(grant.unit)
    assert world.hub.vote(slow.id, grant.lease, world.ballot(slow, grant, outcome)).state == "late"
    assert world.one("SELECT accepted FROM workers WHERE id = ?", slow.id) == 1


def test_retrying_a_vote_is_harmless(world: World) -> None:
    world.submit(simple_graph())
    alice = world.join("alice")
    (grant,) = world.lease(alice)
    outcome, outputs = truth(grant.unit)
    assert world.answer_with(alice, grant, outcome, outputs).state == "counted"
    assert world.hub.vote(alice.id, grant.lease, world.ballot(alice, grant, outcome)).state == "counted"
    assert world.one("SELECT count(*) FROM votes") == 1
    changed, _ = lie(grant.unit)
    with pytest.raises(Conflict, match="different result"):
        world.hub.vote(alice.id, grant.lease, world.ballot(alice, grant, changed))


def test_saboteurs_reporting_errors_cannot_kill_a_task(world: World) -> None:
    run = world.submit(simple_graph())
    for index in range(3):
        saboteur = world.join(f"s{index}")
        world.give_up(saboteur, world.lease(saboteur)[0])
    assert world.one("SELECT review FROM jobs") == "stuck"
    world.referee()
    assert world.run_state(run) == "succeeded"


def test_impossible_task_fails_once_the_referee_gives_up_too(world: World) -> None:
    run = world.submit(simple_graph())
    for index in range(3):
        volunteer = world.join(f"v{index}")
        world.give_up(volunteer, world.lease(volunteer)[0], "stack_overflow")
    assert world.referee(broken=True) == 3
    assert world.run_state(run) == "failed"
    assert "cannot run it either" in str(world.one("SELECT detail FROM nodes"))
    # Submitting again starts over instead of failing instantly.
    again = world.submit(simple_graph())
    assert world.node_states(again) == {"t0": "scheduled"}
    assert world.one("SELECT wanted FROM jobs") == 2


def test_hoarders_cannot_stall_a_computation(world: World) -> None:
    run = world.submit(simple_graph())
    hoarders = [world.join(name) for name in ("h1", "h2")]
    grants = [world.lease(hoarder)[0] for hoarder in hoarders]
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    assert world.lease(alice) == []
    for _ in range(20):
        world.pass_time(31)
        for hoarder, grant in zip(hoarders, grants, strict=True):
            world.hub.heartbeat(hoarder.id, grant.lease)
    assert world.work(alice) == 1, "tasks held for suspiciously long are handed out again"
    world.pass_time(601)
    assert world.work(bob) == 1
    assert world.run_state(run) == "succeeded"


def test_lonely_hub_finishes_with_one_volunteer(world: World) -> None:
    run = world.submit(simple_graph(3))
    world.work(world.join("only"))
    assert world.run_state(run) == "running"
    world.pass_time(61)
    assert world.referee() == 3
    assert world.run_state(run) == "succeeded"


def test_untouched_work_waits_patiently_for_volunteers(world: World) -> None:
    world.submit(simple_graph())
    world.pass_time(10**6)
    assert world.referee() == 0, "a hub does not quietly compute everything itself"


def test_memory_requirements_are_respected_and_explained(world: World) -> None:
    world.submit(simple_graph(2, limits=Limits(memory_bytes=GIB)))
    small = world.join("small")
    reply_leases = world.lease(small, memory=GIB - 1)
    assert reply_leases == []
    with world.hub.db.write() as tx:
        assert world.hub._why_no_work(tx, small.id, GIB - 1) == {"needs more memory than you offer": 2}
    assert len(world.lease(small, 5, memory=GIB)) == 2


# --- memory ---------------------------------------------------------------------------------------------


def test_results_are_reused_across_runs_and_limits(world: World) -> None:
    alice, bob = world.join("alice", approved=True), world.join("bob")
    world.submit(simple_graph(5))
    world.work(alice)
    world.work(bob)
    votes = world.one("SELECT count(*) FROM votes")
    for limits in (Limits(), Limits(fuel=10**14), Limits(output_bytes=2**20), Limits(fuel=1000)):
        assert world.run_state(world.submit(simple_graph(5, limits=limits))) == "succeeded"
    assert world.one("SELECT count(*) FROM votes") == votes
    # Not when the known result would not have fitted, or when the guest could have noticed the difference.
    for limits in (Limits(fuel=999), Limits(output_bytes=1), Limits(memory_bytes=GIB)):
        assert world.run_state(world.submit(simple_graph(5, limits=limits))) == "running"


def test_cancelling_spares_work_that_another_run_needs(world: World) -> None:
    shared, private = world.submit(simple_graph(2)), world.submit(simple_graph(3, name="bigger"))
    alice = world.join("alice")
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
    with pytest.raises(Conflict, match="already cancelled"):
        world.hub.cancel(private)


def test_votes_survive_cancelling_and_resubmitting(world: World) -> None:
    alice, bob = world.join("alice", approved=True), world.join("bob")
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

    def attempt(message: str, **changes: object) -> None:
        with pytest.raises(HubError, match=message):
            world.hub.vote(alice.id, first.lease, world.ballot(alice, first, outcome, **changes))

    attempt("output stdout was not uploaded")
    world.hub.uploaded(first.lease, world.hub.blobs.put(outputs[0]), len(outputs[0]))
    attempt("different hub", hub=bob.id)
    attempt("different worker", worker=bob.id)
    attempt("different unit", unit=second.unit.key)
    attempt("different policy", policy=other)
    attempt("different outcome", outcome=other)
    attempt("never had", log=LogView(size=1, root=other))
    attempt("never had", log=LogView(size=99, root=other))
    forged = world.ballot(alice, first, outcome)
    forged = forged.model_copy(update={"vote": forged.vote.model_copy(update={"signature": "A" * 86 + "=="})})
    with pytest.raises(Forbidden, match="signature"):
        world.hub.vote(alice.id, first.lease, forged)
    greedy = outcome.model_copy(update={"fuel": first.unit.limits.fuel + 1})
    with pytest.raises(HubError, match="more fuel"):
        world.hub.vote(alice.id, first.lease, world.ballot(alice, first, greedy))
    with pytest.raises(NotFound, match="no such lease"):
        world.hub.vote(bob.id, first.lease, world.ballot(bob, first, outcome))
    assert world.one("SELECT count(*) FROM votes") == 0


def test_strangers_cannot_submit(world: World) -> None:
    manifest = simple_graph().manifest()
    with pytest.raises(Forbidden, match="csci hub authorize"):
        world.hub.submit(Identity.generate().id, manifest, "A" * 88)
    with pytest.raises(Forbidden, match="not signed"):
        world.hub.submit(world.scientist.id, manifest, "A" * 88)
    with pytest.raises(Conflict, match="not been uploaded"):
        world.submit_manifest(manifest)


def test_graphs_the_hub_could_never_check_are_refused(world: World) -> None:
    with pytest.raises(HubError, match="can only check"):
        world.submit(simple_graph(limits=Limits(memory_bytes=3 * GIB)))


def test_registration_flood_from_one_network(world: World) -> None:
    def register(index: int, network: str) -> None:
        identity = Identity.from_seed(index.to_bytes(32, "big"))
        world.hub.register(identity.id, RegisterRequest(name="x", platform="other"), network)

    for index in range(100):
        register(index, CAFE)
    with pytest.raises(TooMany):
        register(100, CAFE)
    register(5, CAFE)  # already known
    register(101, OFFICE)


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
    for local in ("127.0.0.1", "::1", "192.168.1.5", "10.0.0.1", "172.17.0.2", "testclient", ""):
        assert label(local) == ""


def test_replayed_requests(world: World) -> None:
    now = int(world.clock.time)
    world.hub.remember_nonce("id", "n1", now + 300)
    with pytest.raises(Conflict, match="already received"):
        world.hub.remember_nonce("id", "n1", now + 300)
    world.hub.remember_nonce("other", "n1", now + 300)
    world.pass_time(301)
    assert world.one("SELECT count(*) FROM nonces") == 0


def test_retraction_entries_can_be_checked_by_anyone(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=1)
    world.submit(simple_graph())
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
    world.referee()
    with world.hub.db.read() as tx:
        entries = [world.hub.log.entry(tx, index) for index in range(world.hub.log.size(tx))]
    (retraction,) = (entry for entry in entries if isinstance(entry, RetractEntry))
    wrong = entries[retraction.index]
    assert isinstance(wrong, AcceptEntry)
    assert retraction.outcome == truth(wrong.unit)[0] != wrong.outcome


def test_garbage_collection_keeps_what_matters(world: World) -> None:
    import os

    world.submit(simple_graph())
    mallory, alice, bob = (world.join(name, approved=True) for name in ("mallory", "alice", "bob"))
    world.work(mallory, lie)
    junk, pending = world.hub.blobs.put(b"abandoned upload"), digest_bytes(b"lie about " + b"")
    for digest in list(world.hub.blobs):
        os.utime(world.hub.blobs.path(digest), (0, 0))
    assert world.hub.collect_garbage() == 1
    assert junk not in world.hub.blobs
    world.work(alice)
    world.work(bob)
    for digest in list(world.hub.blobs):
        os.utime(world.hub.blobs.path(digest), (0, 0))
    assert world.hub.collect_garbage() == 1, "the rejected answer"
    assert pending not in world.hub.blobs
    for (digest,) in world.rows("SELECT digest FROM public_blobs"):
        assert str(digest) in world.hub.blobs
