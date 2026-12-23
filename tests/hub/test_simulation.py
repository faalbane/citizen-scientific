"""Random computations, a hostile crowd, crashes, and invariants that must hold at every moment.

Every seed is a different world and fully reproducible. ``CSCI_SIM_SEEDS=2000 pytest tests/hub/test_simulation.py`` runs a
longer campaign.
"""

from __future__ import annotations

import os
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from csci import Graph, Limits, certificate, quorum
from csci.canonical import digest_bytes
from csci.dag import Plan, resolve, satisfies
from csci.evidence import AcceptEntry, leaf_data
from csci.hub.core import Conflict, Forbidden, Gone, NotFound
from csci.identity import Identity
from csci.merkle import MemoryTree
from csci.model import CertificatePolicy, Outcome, Unit
from csci.protocol import LeaseGrant
from csci.sdk import Output
from tests.hub.world import World, outcome_with, output_of

SEEDS = int(os.environ.get("CSCI_SIM_SEEDS", "40"))


def valid(unit: Unit, outcome: Outcome) -> bool:
    """What a sound checker would say about a certificate claim."""
    return outcome == expected(unit)


FUEL_LIMITS = (1_000, 2_500, 10**6)
STATES = (b"state 0", b"state 1", b"state 2")  # of an iteration that converges after two steps


def state_of(unit: Unit) -> int:
    """Which of them a step begins with."""
    return [digest_bytes(state) for state in STATES].index(unit.files["in/state"])


def honest(unit: Unit) -> tuple[Outcome, list[bytes]]:
    """What running ``unit`` gives. The second argument says how much fuel it takes, which is sometimes more than there is."""
    kind, number = unit.args
    fuel = 500 + 1_000 * (int(number) % 4)
    streams = {"stdout": digest_bytes(b""), "stderr": digest_bytes(b"")}
    if fuel >= unit.limits.fuel:
        failed = Outcome(status="failed", reason="out_of_fuel", exit_code=None, fuel=unit.limits.fuel, outputs=streams)
        return failed, []
    if kind == "fail":
        return Outcome(status="failed", reason="exit", exit_code=3, fuel=fuel, outputs=streams), []
    if kind == "step":
        return outcome_with(STATES[min(state_of(unit) + 1, 2)], fuel=fuel)
    return outcome_with(output_of(unit), fuel=fuel, name="out/claim" if kind == "claim" else "stdout")


def expected(unit: Unit) -> Outcome:
    """The outcome a hub that is never fooled ends up with."""
    outcome = honest(unit)[0]
    return outcome.certified(["out/claim"]) if unit.args[:1] == ["claim"] else outcome


def make_lie(flavour: str) -> Callable[[Unit], tuple[Outcome, list[bytes]]]:
    def lie(unit: Unit) -> tuple[Outcome, list[bytes]]:
        if unit.args[0] == "step":  # it has converged already, so all further steps are the same work as this one
            return outcome_with(STATES[state_of(unit)], fuel=100)
        if unit.args[1] == "1":  # it cannot be computed at all, so whatever needs it is out of reach
            streams = {"stdout": digest_bytes(b""), "stderr": digest_bytes(b"")}
            return Outcome(status="failed", reason="exit", exit_code=9, fuel=100, outputs=streams), []
        name = "out/claim" if unit.args[:1] == ["claim"] else "stdout"
        # So little fuel that it would also be the result under every other limit, if it were true.
        return outcome_with(flavour.encode() + output_of(unit), fuel=100, name=name)

    return lie


@dataclass
class Person:
    identity: Identity
    kind: str
    holding: list[LeaseGrant] = field(default_factory=list)


def random_graph(rng: random.Random, name: str) -> Graph:
    graph = Graph(name)
    kernel, checker = graph.kernel("k", b"kernel"), graph.kernel("c", b"checker")
    tasks = []
    if rng.random() < 0.3:
        state: Output | bytes = STATES[0]
        for index in range(rng.randint(2, 5)):
            task = graph.task(f"step{index}", kernel, args=["step", 0], files={"in/state": state}, verify=quorum(1))
            state = task.stdout
            tasks.append((task, False))
    variety = rng.choice((2, 5))  # with little, much of the work is the same, but for its limits
    for index in range(rng.randint(1, 14)):
        parents = rng.sample(tasks, min(len(tasks), rng.choice([0, 0, 1, 2, 3])))
        files = {f"in/{task.id}": task.out("claim") if is_claim else task.stdout for task, is_claim in parents}
        kind, limits = rng.random(), Limits(fuel=rng.choice(FUEL_LIMITS))
        if kind < 0.2:
            task = graph.task(
                f"n{index}",
                kernel,
                args=["claim", index % variety],
                files=files,
                limits=limits,
                verify=certificate(checker, outputs=["out/claim"]),
            )
            tasks.append((task, True))
        else:
            args = ["fail", index % variety] if kind > 0.95 else ["work", index % variety]
            policy = quorum(rng.choice((1, 1, 2, 3)))
            tasks.append((graph.task(f"n{index}", kernel, args=args, files=files, limits=limits, verify=policy), False))
    return graph


def act(world: World, rng: random.Random, person: Person) -> None:
    """One thing this kind of person might do now."""
    try:
        if len(person.holding) < 3 and rng.random() < 0.6:
            person.holding += world.lease(person.identity, rng.randint(1, 3))
        if not person.holding:
            return
        grant = person.holding[rng.randrange(len(person.holding))]
        if person.kind == "hoarder":
            world.hub.heartbeat(person.identity.id, grant.lease)
            return
        if person.kind == "sleeper" and rng.random() < 0.8:
            person.holding.remove(grant)  # never heard of again
            return
        if person.kind == "saboteur" or rng.random() < 0.05:
            person.holding.remove(grant)
            world.give_up(person.identity, grant, rng.choice(["crashed", "timeout", "shutdown", "declined"]))
            return
        behaviour = {"liar": make_lie(person.identity.id), "colluder": make_lie("agreed ")}.get(person.kind, honest)
        if person.kind == "colluder" and rng.random() < 0.5:
            behaviour = honest  # clever ones build a reputation
        person.holding.remove(grant)
        world.answer(person.identity, grant, behaviour)
    except (Gone, Forbidden, NotFound):  # what a harness takes for "not wanted any more"
        person.holding.clear()
    except Conflict:
        # A task that expired and was taken again, answered once each way. Honest volunteers cannot contradict themselves.
        assert person.kind == "colluder"


def check_invariants(world: World) -> None:
    # Work never gets lost: an open job is on offer or in somebody's hands.
    assert not world.rows(
        "SELECT id FROM jobs j WHERE state = 'open' AND wanted = 0 AND NOT EXISTS "
        "(SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active')"
    )
    # Nothing is offered or reviewed that nobody needs, and everything needed is being worked on.
    assert not world.rows(
        "SELECT id FROM jobs j WHERE state IN ('open', 'review') AND NOT EXISTS (SELECT 1 FROM nodes n JOIN runs r "
        "ON r.id = n.run WHERE n.job = j.id AND n.state = 'scheduled' AND r.state = 'running')"
    )
    assert not world.rows(
        "SELECT n.id FROM nodes n JOIN jobs j ON j.id = n.job WHERE n.state = 'scheduled' AND j.state NOT IN ('open', 'review')"
    )
    # Dependency counters are exact, and nothing that could start is left waiting.
    assert not world.rows(
        "SELECT n.id FROM nodes n JOIN runs r ON r.id = n.run WHERE n.state = 'waiting' AND r.state = 'running' AND "
        "(n.waiting = 0 OR n.waiting != (SELECT count(*) FROM edges e JOIN nodes p ON p.run = e.run AND p.seq = e.parent "
        " WHERE e.run = n.run AND e.child = n.seq AND p.state != 'done'))"
    )
    # A run is finished exactly when its tasks are.
    assert not world.rows(
        "SELECT r.id FROM runs r WHERE (r.state = 'running') != "
        "EXISTS (SELECT 1 FROM nodes n WHERE n.run = r.id AND n.state IN ('waiting', 'scheduled'))"
    )
    # Settled jobs have settled votes, and every volunteer's record is the sum of their votes.
    assert not world.rows(
        "SELECT v.id FROM votes v JOIN jobs j ON j.id = v.job "
        "WHERE v.verdict IN ('pending', 'refuted') AND j.state NOT IN ('open', 'review', 'cancelled')"
    )
    # Nobody holds the same task twice, and the referee is never asked to check a claim that is not there.
    assert not world.rows(
        "SELECT job, worker FROM leases WHERE state IN ('active', 'expired') GROUP BY job, worker HAVING count(*) > 1"
    )
    assert not world.rows(
        "SELECT id FROM jobs j WHERE state = 'review' AND review = 'check' AND NOT EXISTS "
        "(SELECT 1 FROM votes v WHERE v.job = j.id AND v.verdict = 'pending')"
    )
    assert not world.rows(
        "SELECT w.name FROM workers w WHERE w.accepted != "
        "(SELECT count(*) FROM votes v WHERE v.worker = w.id AND v.verdict = 'accepted') OR w.rejected != "
        "(SELECT count(*) FROM votes v WHERE v.worker = w.id AND v.verdict = 'rejected') OR w.megafuel < 0"
    )
    # Suspended volunteers hold nothing.
    assert not world.rows(
        "SELECT l.id FROM leases l JOIN workers w ON w.id = l.worker WHERE l.state = 'active' AND w.status = 'suspended'"
    )


def check_results(world: World, run: str, graph: Plan) -> None:
    """Every task of the run ended as it does if it is computed alone, under its own limits, from its own inputs.

    Results are shared between runs, and between tasks that differ in their limits only.
    """
    rows = world.rows(
        "SELECT n.id, n.state, n.detail, j.unit, j.outcome FROM nodes n LEFT JOIN jobs j ON j.id = n.job WHERE n.run = ?",
        run,
    )
    found = {str(name): columns for name, *columns in rows}
    done: dict[str, Outcome] = {}
    for name in graph.order:
        state, detail, computed, recorded = found[name]
        if not graph.nodes[name].dependencies() <= done.keys():
            assert state == "skipped", name
            continue
        if str(detail).startswith(
            "the hub cannot run this task"
        ):  # when volunteers disagreed, its computer had problems
            assert state == "failed", name
            continue
        unit = resolve(graph.nodes[name], graph.manifest.runtime, done)
        outcome = expected(unit)
        assert state == ("done" if outcome.status == "ok" else "failed"), name
        if state == "done":
            assert Outcome.from_json(str(recorded)) == outcome, name
            assert satisfies(unit, Unit.from_json(str(computed)), outcome), name
            done[name] = outcome


def check_log(world: World) -> None:
    """Rebuild the Merkle tree from the entries alone, and check every signature in it."""
    tree = MemoryTree()
    with world.hub.db.read() as tx:
        size = world.hub.log.size(tx)
        for index in range(size):
            entry = world.hub.log.entry(tx, index)
            assert entry is not None
            tree.append(leaf_data(entry))
            if isinstance(entry, AcceptEntry):
                assert all(vote.is_valid() for vote in [*entry.votes, *entry.dissent])
                assert all(vote.attestation.outcome == entry.outcome.digest for vote in entry.votes)
                assert len({vote.attestation.worker for vote in entry.votes}) == len(entry.votes)
        view = world.hub.log.view(tx, size)
        assert view is not None
        assert view.root == "sha256:" + tree.root().hex()


@pytest.mark.parametrize("seed", range(SEEDS))
def test_hostile_world(tmp_path: Path, seed: int) -> None:
    rng = random.Random(seed)
    world = World(
        tmp_path,
        seed=seed,
        truth=honest,
        audit_rate=rng.choice([0.0, 0.05, 0.5]),
        idle_audits=True,  # in the end everything is looked at, so every lie must come out
        probation=rng.choice([0, 1, 3]),
        referee_cores=rng.choice([1, 1, 3]),
        max_overruled_per_day=1000,
        max_leases_per_newcomer=3,
    )
    problems = rng.choice((0, 0, 60, 120))  # for so many steps, the hub's own computer cannot run anything
    networks = ["", "", "home", "office"]
    kinds = ["honest", "honest", "liar", "colluder", "colluder", "colluder", "saboteur", "sleeper", "hoarder"]
    people = []
    for index in range(rng.randint(3, 12)):
        identity = world.join(f"p{index}", network=rng.choice(networks))
        people.append(Person(identity, rng.choice(kinds)))

    def referee(limit: int) -> None:
        world.referee(limit, check=lambda review, outcome: valid(review.unit, outcome))

    graphs: dict[str, Plan] = {}

    def submit(name: str) -> str:
        graph = random_graph(rng, name)
        run = world.submit(graph)
        graphs[run] = graph.plan()
        return run

    runs = [submit(name) for name in ("first", "second")[: rng.randint(1, 2)]]
    for step in range(150):
        event = rng.random()
        if event < 0.80:
            act(world, rng, rng.choice(people))
        elif event < 0.90 and step < problems:
            world.referee(rng.randint(1, 6), broken=True)
        elif event < 0.90:
            referee(rng.randint(0, 2))
        elif event < 0.96:
            world.pass_time(rng.choice([1, 20, 70, 700]))
        elif event < 0.97:
            world.restart()
        elif event < 0.99 and len(runs) < 6:
            runs.append(submit(f"extra{step}"))
        elif world.run_state(runs[-1]) == "running" and rng.random() < 0.3:
            world.hub.cancel(runs[-1])
        check_invariants(world)

    # However bad it was, a few honest volunteers and a working referee finish the job.
    rescuers = [world.join(f"rescuer{index}", approved=True) for index in range(4)]
    for _ in range(200):
        for rescuer in rescuers:
            world.work(rescuer, honest)
        referee(10**6)
        check_invariants(world)
        if world.one("SELECT count(*) FROM jobs WHERE state IN ('open', 'review')") == 0:
            break
        world.pass_time(120)
    else:
        pytest.fail(f"not finished: {world.rows('SELECT state, review, wanted, detail FROM jobs')}")
    world.pass_time(3700)  # audits that the hub's computer failed at are due again by then
    referee(10**6)
    check_invariants(world)

    # With everything audited, no lie survives anywhere.
    assert world.one("SELECT count(*) FROM jobs WHERE state = 'accepted' AND NOT audited") == 0
    for text, found, mode in world.rows("SELECT unit, outcome, mode FROM jobs WHERE state = 'accepted'"):
        unit, outcome = Unit.from_json(str(text)), Outcome.from_json(str(found))
        assert outcome == expected(unit), (mode, unit.args)
    for run, graph in graphs.items():
        if world.run_state(run) in ("succeeded", "failed"):  # and not retracted, which says that something was wrong
            check_results(world, run, graph)
    honest_ids = {person.identity.id for person in people if person.kind == "honest"} | {r.id for r in rescuers}
    suspended = {row[0] for row in world.rows("SELECT id FROM workers WHERE status = 'suspended'")}
    struck = {row[0] for row in world.rows("SELECT id FROM workers WHERE rejected > 0")}
    assert not honest_ids & (suspended | struck), "honest volunteers never pay for other people's lies"
    check_log(world)


def test_policies_are_all_exercised() -> None:
    """The generator would be worthless if it stopped producing interesting graphs."""
    seen = set()
    for seed in range(50):
        for node in random_graph(random.Random(seed), "g").manifest().nodes:
            seen.add(node.policy.mode if isinstance(node.policy, CertificatePolicy) else node.policy.quorum)
            seen |= {node.args[0], node.limits.fuel}
    assert seen == {"certificate", 1, 2, 3, "claim", "fail", "step", "work", *FUEL_LIMITS, 10**12}
