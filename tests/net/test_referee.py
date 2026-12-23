"""The hub's own computer: what it looks at first, and when it must not trust itself."""

from __future__ import annotations

import errno
import logging
import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from csci import certificate
from csci.hub import referee as referee_module
from csci.hub.referee import Referee
from csci.identity import Identity
from csci.model import Outcome, Unit
from csci.runtime.errors import HostError
from csci.sdk import Graph, Kernel
from tests.hub.world import World, outcome_with, output_of, simple_graph, truth
from tests.net.support import eventually

Lie = Callable[[Unit], tuple[Outcome, list[bytes]]]


def lie(unit: Unit) -> tuple[Outcome, list[bytes]]:
    return outcome_with(output_of(unit, "wrong "))


class Machine:
    """What the hub's computer calculates. ``results`` come first, whatever they are; after that it is healthy."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.results: list[Callable[[Unit], tuple[Outcome, list[bytes]]] | Exception] = []
        self.calls: list[Unit] = []
        self.healthy = True
        self.examined = 0
        self.gate: threading.Event | None = None
        self.active: list[str] = []
        self.overlaps = 0
        self.referee = Referee(world.hub, execute=self.execute, healthy=self.probe)

    def execute(self, unit: Unit, cancel: threading.Event) -> Outcome:
        self.overlaps += unit.key in self.active
        self.active.append(unit.key)
        try:
            return self._execute(unit, cancel)
        finally:
            self.active.remove(unit.key)

    def _execute(self, unit: Unit, cancel: threading.Event) -> Outcome:
        self.calls.append(unit)
        while self.gate is not None and not self.gate.is_set():
            if cancel.wait(0.002):
                raise HostError("cancelled", "stopped after 0 s")
        result = self.results.pop(0) if self.results else truth
        if isinstance(result, Exception):
            raise result
        outcome, outputs = result(unit)
        for data in outputs:
            self.world.hub.blobs.put(data)
        return outcome

    def probe(self) -> bool:
        self.examined += 1
        return self.healthy

    def work(self, limit: int = 100) -> int:
        """Everything that is waiting, on this thread. Returns how many things that was."""
        for done in range(limit):
            if not self.referee.run_once("check") and not self.referee.run_once("execute"):
                return done
        return limit


@pytest.fixture
def machine(world: World) -> Machine:
    return Machine(world)


def dispute(world: World, tasks: int = 1, **options: object) -> tuple[Identity, Identity]:
    """Two approved volunteers who disagree about every task."""
    world.submit(simple_graph(tasks, **options))  # type: ignore[arg-type]
    alice, mallory = world.join("alice", approved=True), world.join("mallory", approved=True)
    world.work(alice)
    world.work(mallory, lie)
    return alice, mallory


def verdicts(world: World) -> dict[str, object]:
    query = "SELECT w.name, v.verdict FROM votes v JOIN workers w ON w.id = v.worker"
    return {str(name): verdict for name, verdict in world.rows(query)}


def job(world: World, column: str) -> object:
    return world.one(f"SELECT {column} FROM jobs ORDER BY id LIMIT 1")


# --- ruling against somebody ----------------------------------------------------------------------------


def test_a_volunteer_is_overruled_only_by_a_result_that_repeats(world: World, machine: Machine) -> None:
    dispute(world)
    assert machine.work() == 1
    assert (len(machine.calls), machine.examined) == (2, 1)
    assert verdicts(world) == {"alice": "accepted", "mallory": "rejected"}


def test_agreement_needs_no_second_look(world: World, machine: Machine) -> None:
    world.submit(simple_graph())
    for name in ("alice", "bob"):
        world.work(world.join(name))
    assert machine.work() == 1
    assert (len(machine.calls), machine.examined) == (1, 0)
    assert job(world, "state") == "accepted"


@pytest.mark.parametrize("glitch", [0, 1], ids=["the first time", "the second time"])
def test_a_glitch_harms_nobody(world: World, machine: Machine, glitch: int) -> None:
    """Memory flips a bit now and then. The two runs differ, so neither counts, and the task is looked at again."""
    dispute(world)
    machine.results = [truth, truth]
    machine.results[glitch] = lambda unit: outcome_with(output_of(unit, "glitch "))
    assert machine.referee.run_once("execute")
    assert (job(world, "state"), job(world, "referee_errors")) == ("review", 1)
    assert set(verdicts(world).values()) == {"pending"}
    machine.work()
    assert verdicts(world) == {"alice": "accepted", "mallory": "rejected"}


def test_somebody_who_disagrees_at_the_last_moment_gets_a_second_look(world: World, machine: Machine) -> None:
    world.submit(simple_graph())
    late = world.join("late")
    (grant,) = world.lease(late)
    world.pass_time(120)
    for name in ("alice", "bob"):
        world.work(world.join(name))

    def meanwhile(unit: Unit) -> tuple[Outcome, list[bytes]]:
        world.answer(late, grant, lie)
        return truth(unit)

    machine.results = [meanwhile]
    assert machine.work() == 1
    assert (len(machine.calls), machine.examined) == (2, 1)
    assert verdicts(world) == {"alice": "accepted", "bob": "accepted", "late": "rejected"}


def test_a_broken_machine_overrules_nobody(world: World, machine: Machine) -> None:
    """It is wrong reliably, every time in the same way. Only the self-test can tell."""
    dispute(world)
    machine.healthy = False
    machine.results = [lambda unit: outcome_with(output_of(unit, "broken "))] * 100
    assert machine.work() == 3
    assert job(world, "state") == "failed", "nobody knows who is right, so nobody is"
    assert set(verdicts(world).values()) == {"void"}
    assert world.one("SELECT sum(rejected) FROM workers") == 0


def test_a_broken_machine_retracts_nothing(world: World, machine: Machine) -> None:
    world.submit(simple_graph())
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    assert job(world, "state") == "accepted"
    with world.hub.db.write() as tx:
        world.hub._queue_audit(tx, 1, 1.0)
    machine.healthy = False
    machine.results = [lambda unit: outcome_with(output_of(unit, "broken "))] * 100
    assert machine.work() == 1
    assert (job(world, "state"), job(world, "audited")) == ("accepted", 0)
    assert world.one("SELECT count(*) FROM log WHERE kind = 'retract'") == 0
    assert machine.work() == 0, "not again before an hour has passed"
    machine.healthy, machine.results = True, []
    world.pass_time(3700)
    assert machine.work() == 1
    assert job(world, "audited") == 1


# --- certificates ---------------------------------------------------------------------------------------


def certified(graph: Graph, kernel: Kernel, **options: object) -> None:
    graph.task("t", kernel, verify=certificate(graph.kernel("checker", b"checker"), outputs=["stdout"]), **options)  # type: ignore[arg-type]


@pytest.fixture
def certificates(world: World) -> World:
    graph = Graph("certificates")
    certified(graph, graph.kernel("k", b"kernel"))
    world.submit(graph)
    return world


def accept(_: Unit) -> tuple[Outcome, list[bytes]]:
    return outcome_with(b"")


def reject(_: Unit) -> tuple[Outcome, list[bytes]]:
    outcome, outputs = outcome_with(b"")
    return Outcome.from_wire({**outcome.to_wire(), "status": "failed", "exit_code": 1}), outputs


def test_a_claim_is_refused_only_if_the_checker_repeats_itself(certificates: World, machine: Machine) -> None:
    world, alice = certificates, certificates.join("alice", approved=True)
    world.work(alice)
    machine.results = [reject, accept]
    assert machine.referee.run_once("check")
    first, second = machine.calls
    assert first == second, "the same check, down to the challenge"
    assert verdicts(world) == {"alice": "pending"}
    assert machine.referee.run_once("check"), "tried again"
    assert (job(world, "state"), verdicts(world)) == ("accepted", {"alice": "accepted"})


def test_a_broken_machine_refuses_no_claims(certificates: World, machine: Machine) -> None:
    world = certificates
    world.work(world.join("alice", approved=True))
    machine.healthy, machine.results = False, [reject] * 100
    machine.work()
    assert "refuted" not in verdicts(world).values()
    assert world.one("SELECT sum(rejected) FROM workers") == 0


def test_every_check_gets_a_challenge_of_its_own(certificates: World, machine: Machine) -> None:
    world = certificates
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
        machine.results = [reject, reject]
        assert machine.referee.run_once("check")
    challenges = [unit.env["CSCI_CHALLENGE"] for unit in machine.calls]
    assert challenges[0] == challenges[1] != challenges[2] == challenges[3]


def test_a_task_nobody_could_ever_certify_fails(certificates: World, machine: Machine) -> None:
    world = certificates
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
        machine.results = [reject, reject]
        machine.referee.run_once("check")
    machine.calls.clear()
    machine.results = [truth, reject, truth, reject]
    assert machine.referee.run_once("execute")
    assert (len(machine.calls), machine.examined) == (4, 3), "that, too, is only declared after a second look"
    assert job(world, "detail") == "the checker rejects even the kernel's own output"


def test_one_glitch_does_not_fail_a_task_for_good(certificates: World, machine: Machine) -> None:
    world = certificates
    for name in ("m1", "m2"):
        world.work(world.join(name, approved=True), lie)
        machine.results = [reject, reject]
        machine.referee.run_once("check")
    machine.results = [truth, reject, truth, accept]
    assert machine.referee.run_once("execute")
    assert job(world, "state") == "review"
    machine.results = [truth, accept, truth, accept]
    assert machine.referee.run_once("execute")
    assert job(world, "state") == "accepted"


def test_an_audit_that_cannot_come_to_an_end_does_not_go_on_forever(certificates: World, machine: Machine) -> None:
    """Somebody's claim passed the checker, although the kernel itself produces nothing that does."""
    world = certificates
    world.work(world.join("alice", approved=True), lie)
    machine.results = [accept]
    machine.work()
    assert job(world, "state") == "accepted"
    with world.hub.db.write() as tx:
        world.hub._queue_audit(tx, 1, 2.0)
    machine.results = [truth, reject] * 50
    assert machine.work() == 1
    assert job(world, "state") == "accepted"
    world.pass_time(3700)
    assert machine.work() == 1, "once an hour"


# --- what comes first -----------------------------------------------------------------------------------


def background(world: World, count: int) -> None:
    """Accepted results that this hub still has to audit."""
    world.submit(simple_graph(count, name="old", args=["old"]))
    for name in ("old1", "old2"):
        world.work(world.join(name, approved=True))
    with world.hub.db.write() as tx:
        for (number,) in world.rows("SELECT id FROM jobs WHERE state = 'accepted'"):
            world.hub._queue_audit(tx, int(str(number)), 1.0)


def order(machine: Machine) -> list[str]:
    """Which kind of thing was executed in which turn. A task in dispute is executed twice, which counts once here."""
    units = {unit.key: unit for unit in machine.calls}
    return ["audit" if unit.args[0] == "old" else "dispute" for unit in units.values()]


def test_every_fourth_turn_belongs_to_the_audits(world: World, machine: Machine) -> None:
    background(world, 3)
    dispute(world, 9, args=["new"])
    while machine.referee.run_once("execute"):
        pass
    assert order(machine) == [*["dispute"] * 3, "audit"] * 3


def test_checks_have_a_lane_of_their_own(certificates: World, machine: Machine) -> None:
    world = certificates
    world.submit(simple_graph(name="other"))
    for name in ("alice", "bob"):
        world.work(world.join(name))
    machine.gate = threading.Event()
    machine.referee.start()
    eventually(lambda: len(machine.calls) == 2, "a check and an execution at the same time")
    assert {tuple(unit.env) for unit in machine.calls} == {("CSCI_CHALLENGE",), ()}
    machine.gate.set()
    machine.referee.stop()


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(referee_module, "_IDLE_SECONDS", 0.005)


@pytest.mark.usefixtures("quick")
def test_background_audits_make_way(world: World, machine: Machine) -> None:
    background(world, 1)
    machine.gate = threading.Event()
    machine.referee.start()
    eventually(lambda: machine.calls, "the audit to begin")
    dispute(world, args=["new"])
    eventually(lambda: len(machine.calls) == 2, "the dispute to take its place")
    assert order(machine) == ["audit", "dispute"]
    machine.gate.set()
    eventually(lambda: job(world, "audited"), "the audit to be made up for")
    machine.referee.stop()
    assert world.one("SELECT max(referee_errors) FROM jobs") == 0, "being interrupted is no failure"


@pytest.mark.usefixtures("quick")
def test_an_audit_that_got_its_turn_is_not_interrupted(world: World, machine: Machine) -> None:
    """Whoever could cause one dispute after another would otherwise keep the hub from ever auditing anything."""
    background(world, 1)
    dispute(world, 30, args=["new"])
    for _ in range(3):
        assert machine.referee.run_once("execute")
    machine.calls.clear()
    machine.gate = threading.Event()
    machine.referee.start()
    eventually(lambda: machine.calls)
    for _ in range(50):
        world.hub.blocking_reviews()
        threading.Event().wait(0.002)
    assert (order(machine), len(machine.calls)) == (["audit"], 1), "still at it, with 27 disputes waiting"
    machine.gate.set()
    eventually(lambda: world.one("SELECT audited FROM jobs WHERE id = 1"), "the audit to finish")
    machine.referee.stop()


# --- trouble --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["timeout", "engine", "crashed"])
def test_what_this_machine_cannot_run(world: World, machine: Machine, reason: str) -> None:
    dispute(world)
    message = 'File "/srv/csci/venv/lib/python3.13/site-packages/x.py"' if reason == "crashed" else "no luck"
    machine.results = [HostError(reason, message)] * 3  # type: ignore[arg-type]
    assert machine.work() == 3
    assert job(world, "state") == "failed"
    detail = str(job(world, "detail"))
    assert detail.startswith("the hub cannot run this task to settle it: ")
    assert "/srv" not in detail, "this is public"
    assert set(verdicts(world).values()) == {"void"}


def test_volunteers_who_agree_can_do_without_the_hub(world: World, machine: Machine) -> None:
    world.submit(simple_graph())
    for name in ("alice", "bob"):
        world.work(world.join(name))
    machine.results = [HostError("timeout", "too slow")] * 3
    assert machine.work() == 3
    assert job(world, "state") == "open"
    world.work(world.join("carol"))
    assert job(world, "state") == "accepted", "one vote more than usual"


@pytest.mark.parametrize(
    "trouble",
    [OSError(errno.ENOSPC, "No space left on device"), OSError(errno.EMFILE, ""), sqlite3.OperationalError("locked")],
    ids=["disk", "files", "database"],
)
@pytest.mark.usefixtures("quick")
def test_a_hub_in_trouble_holds_nothing_against_the_task(
    world: World,
    machine: Machine,
    monkeypatch: pytest.MonkeyPatch,
    trouble: Exception,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """However long the disk is full. The task stays where it is, and this machine takes a break between attempts."""
    monkeypatch.setattr(referee_module, "_TROUBLE_SECONDS", 0.01)
    dispute(world)
    machine.results = [trouble] * 10
    machine.referee.start()
    eventually(lambda: job(world, "state") == "accepted")
    machine.referee.stop()
    assert job(world, "referee_errors") == 0
    assert caplog.text.count("the referee ran into trouble") == 10


def test_a_task_that_trips_the_referee_does_not_block_the_others(
    world: World, machine: Machine, caplog: pytest.LogCaptureFixture
) -> None:
    dispute(world, 2)
    poisoned = int(str(job(world, "id")))
    review = world.hub.next_review("execute")
    assert review is not None and review.job == poisoned

    def execute(unit: Unit, _: threading.Event) -> Outcome:
        if unit == review.unit:
            raise ZeroDivisionError("a bug")
        return truth(unit)[0]

    referee = Referee(world.hub, execute=execute, healthy=lambda: True)
    for data in (truth(Unit.from_json(str(unit)))[1][0] for (unit,) in world.rows("SELECT unit FROM jobs")):
        world.hub.blobs.put(data)
    for _ in range(4):
        assert referee.run_once("execute")
    states = dict(world.rows("SELECT id, state FROM jobs"))
    assert states.pop(poisoned) == "failed"
    assert list(states.values()) == ["accepted"]
    assert "ZeroDivisionError" in caplog.text
    assert job(world, "detail") == "the hub cannot run this task to settle it: ZeroDivisionError"


@pytest.mark.usefixtures("quick")
def test_stopping_interrupts_whatever_runs(world: World, machine: Machine, caplog: pytest.LogCaptureFixture) -> None:
    dispute(world)
    machine.gate = threading.Event()
    machine.referee.start()
    eventually(lambda: machine.calls)
    assert machine.referee.alive
    machine.referee.stop()
    assert not machine.referee.alive
    assert (job(world, "state"), job(world, "referee_errors")) == ("review", 0), "as if nothing had happened"
    assert not machine.referee.run_once("execute"), "and nothing new begins"
    assert [record for record in caplog.records if record.levelno >= logging.WARNING] == []


def test_two_threads_never_do_the_same(tmp_path: Path) -> None:
    world = World(tmp_path / "hub", audit_rate=0, referee_cores=3)
    machine = Machine(world)
    dispute(world, 9)
    machine.gate = threading.Event()
    machine.referee.start()
    eventually(lambda: len(machine.active) == 3)
    machine.gate.set()
    eventually(lambda: world.one("SELECT count(*) FROM jobs WHERE state = 'accepted'") == 9)
    machine.referee.stop()
    assert machine.overlaps == 0
    world.hub.close()


def test_the_real_probe_passes_on_this_machine(world: World) -> None:
    assert Referee(world.hub)._probe()
