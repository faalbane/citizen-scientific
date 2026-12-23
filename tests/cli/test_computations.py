"""``csci submit``, ``status``, ``logs``, ``results`` and ``cancel``."""

from __future__ import annotations

import itertools
import math
import os
import signal
import sys
import threading
import time
from fractions import Fraction
from pathlib import Path

import pytest

from csci import Graph, certificate, quorum
from csci.canonical import digest_bytes
from csci.cli import computations
from csci.cli.computations import collusion_risk, risk_warning
from csci.client import HubClient, HubRefused, KnownHubs
from csci.identity import Identity, short_id
from csci.model import Outcome, Unit
from tests.cli.conftest import Cli, RealHub, write_graph
from tests.conftest import HELLO
from tests.hub.world import World, outcome_with, output_of, simple_graph

PERMANENT = "will be public, and will stay public"


# --- the risk of collusion ------------------------------------------------------------------------------


@pytest.mark.parametrize(("share", "quorum", "tasks"), [(0.5, 1, 3), (0.25, 2, 4), (0.5, 3, 6), (0.75, 2, 1)])
def test_the_risk_is_the_sum_over_all_ways_to_be_unlucky(share: float, quorum: int, tasks: int) -> None:
    """Counted out: every task either goes to the colluders completely or it does not."""
    lost = Fraction(share) ** quorum
    total = Fraction(0)
    for fate in itertools.product((True, False), repeat=tasks):
        if any(fate):
            total += math.prod(lost if colluded else 1 - lost for colluded in fate)
    assert collusion_risk(share, quorum, tasks) == pytest.approx(float(total))


def test_the_risk_at_its_limits() -> None:
    assert collusion_risk(0.02, 2, 0) == 0
    assert collusion_risk(0, 2, 1000) == 0
    assert collusion_risk(1, 3, 1) == 1
    assert collusion_risk(0.02, 2, 1) == pytest.approx(0.0004)
    # The table in docs/trust-model.md.
    assert round(100 * collusion_risk(0.02, 2, 1000)) == 33
    assert round(100 * collusion_risk(0.05, 3, 1000)) == 12


def graph_of(**tasks_by_quorum: int) -> Graph:
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    for name, tasks in tasks_by_quorum.items():
        verify = certificate(kernel, outputs=["stdout"]) if name == "checked" else quorum(int(name[1:]))
        for index in range(tasks):
            graph.task(f"{name}-{index}", kernel, args=[name, index], verify=verify)
    return graph


def test_the_risk_is_mentioned_when_it_matters() -> None:
    assert risk_warning(graph_of(q2=263).plan()) == ""
    warning = risk_warning(graph_of(q2=264, checked=5).plan())
    assert "2% of the work" in warning
    assert "probability of 10%" in warning
    for remedy in ("quorum(3)", "audits", "csci verify --replay all"):
        assert remedy in warning
    assert risk_warning(graph_of(checked=1000).plan()) == "", "a checker does not care who computed"
    assert risk_warning(graph_of(q3=1000).plan()) == ""
    assert "probability of 11%" in risk_warning(graph_of(q1=1, q2=250).plan()), "risks of different quorums add up"


# --- csci submit ----------------------------------------------------------------------------------------


def test_submitting_asks_first(cli: Cli, world: World, graph: Path) -> None:
    for answer in ("n\n", "\n", ""):
        refused = cli("submit", graph, answer=answer)
        assert refused.status == 2
        assert PERMANENT in refused.out
        assert "nothing was submitted" in refused.err
    assert world.rows("SELECT * FROM runs") == []

    accepted = cli("submit", graph, "-p", "parts=3", answer="y\n")
    assert accepted.status == 0
    assert "Saying ok, twice over\n  5 tasks, 2 files of " in accepted.out
    assert "  4 tasks verified by a quorum of 1\n  1 task verified by a checker program\n" in accepted.out
    assert "Run        greeting-1\n" in accepted.out
    assert f"Dashboard  {os.environ['CSCI_HUB']}/\n" in accepted.out
    assert world.run_state("greeting-1") == "running"


def test_the_next_commands_can_be_pasted(cli: Cli, world: World, graph: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    url = os.environ["CSCI_HUB"]
    assert "Progress   csci status greeting-1\n" in cli("submit", graph, "--yes").out
    monkeypatch.delenv("CSCI_HUB")
    result = cli("submit", graph, "--yes", "--hub", url)
    assert f"Progress   csci status greeting-2 --hub {url}\n" in result.out
    assert f"Results    csci results greeting-2 --hub {url} -o greeting-2\n" in result.out


def test_a_stranger_learns_what_the_operator_has_to_do(cli: Cli, world: World, graph: Path) -> None:
    world.hub.revoke(world.scientist.id)
    result = cli("submit", graph, "--yes")
    assert result.status == 2
    assert f"\n  csci hub authorize DIR {world.scientist.id}\n" in result.err
    assert "does not accept computations signed with your key yet" in result.err


def test_other_refusals_are_passed_on(cli: Cli, world: World, tmp_path: Path) -> None:
    source = (
        "from csci import Graph\n"
        "graph = Graph('greedy')\n"
        "graph.task('t', graph.kernel('k', b'x'), args=['x' * 65536] * 40)\n"
    )
    result = cli("submit", write_graph(tmp_path / "g", source), "--yes")
    assert result.status == 2
    assert "the hub declined: task 't' takes 262" in result.err
    assert "put large arguments into files" in " ".join(result.err.split())


@pytest.mark.parametrize(
    ("limits", "complaint"),
    [
        (
            "limits=Limits(fuel=2 * 10**13)",
            "task big may use 2.0e+13 fuel, and A csci hub accepts up to 1.0e+13. Split the work into",
        ),
        (
            "limits=Limits(memory_bytes=3 * 2**30)",
            "task big may use 3.0 GiB of memory, and A csci hub accepts up to 2.0 GiB.",
        ),
        (
            "verify=certificate(k, outputs=['stdout'], limits=Limits(memory_bytes=3 * 2**30))",
            "the checker of task big may use 3.0 GiB of memory, and A csci hub accepts up to 2.0 GiB.",
        ),
    ],
)
def test_tasks_that_are_too_large_are_noticed_before_anything_is_uploaded(
    cli: Cli, world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limits: str, complaint: str
) -> None:
    monkeypatch.setattr(HubClient, "upload", lambda *_: pytest.fail("nothing may be uploaded"))
    path = tmp_path / "graph.py"
    path.write_text(
        "from csci import Graph, Limits, certificate\n"
        "graph = Graph('large')\n"
        "k = graph.kernel('k', b'kernel')\n"
        f"graph.task('big', k, {limits})\n"
    )
    result = cli("submit", path, "--yes")
    assert result.status == 2
    assert complaint in " ".join(result.err.split())


def test_only_what_the_hub_lacks_is_uploaded(
    cli: Cli, world: World, graph: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uploads: list[str] = []
    upload = HubClient.upload

    def spy(self: HubClient, path: str, data: bytes, cancel: threading.Event) -> None:
        uploads.append(digest_bytes(data))
        upload(self, path, data, cancel)

    monkeypatch.setattr(HubClient, "upload", spy)
    assert cli("submit", graph, "--yes").status == 0
    assert sorted(uploads) == sorted(
        {digest_bytes((graph.parent / f"{name}.wasm").read_bytes()) for name in ("hello", "quiet")}
    )
    uploads.clear()
    assert cli("submit", graph, "--yes", "-p", "parts=9").status == 0
    assert uploads == []


def test_a_busy_hub_gets_time(cli: Cli, world: World, graph: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    upload, refusals, naps = HubClient.upload, [429, 429], []

    def crowded(self: HubClient, path: str, data: bytes, cancel: threading.Event) -> None:
        if refusals:
            raise HubRefused(refusals.pop(), "too many requests from your network; slow down")
        upload(self, path, data, cancel)

    monkeypatch.setattr(HubClient, "upload", crowded)
    monkeypatch.setattr(computations.time, "sleep", naps.append)
    assert cli("submit", graph, "--yes").status == 0
    assert [nap for nap in naps if nap >= 1] == [1, 1], "shorter ones are the hub's"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_interrupting_a_large_upload(cli: Cli, world: World, graph: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing is submitted, and nobody has to wait for what is already on its way."""
    turn, stopped = itertools.count(), []

    def endless(_client: HubClient, _path: str, _data: bytes, cancel: threading.Event) -> None:
        if next(turn) == 0:  # what Ctrl-C does; a signal to this thread would not wake the one that waits for it
            signal.pthread_kill(threading.main_thread().ident or 0, signal.SIGINT)
        stopped.append(cancel.wait(30))

    monkeypatch.setattr(HubClient, "upload", endless)
    before = signal.signal(signal.SIGINT, signal.default_int_handler)  # a background job ignores it
    try:
        result = cli("submit", graph, "--yes")
    finally:
        signal.signal(signal.SIGINT, before)
    assert (result.status, result.err.splitlines()[-1]) == (130, "Interrupted.")
    deadline = time.monotonic() + 30
    while not stopped and time.monotonic() < deadline:  # the thread that sends it may need another moment
        time.sleep(0.01)
    assert stopped and all(stopped)
    assert world.rows("SELECT * FROM runs") == []


@pytest.mark.parametrize(
    ("arguments", "status", "ending"), [([], 0, "succeeded"), (["fail"], 1, "failed: 2 tasks failed")]
)
def test_waiting_for_the_end(
    cli: Cli,
    world: World,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    arguments: list[str],
    status: int,
    ending: str,
) -> None:
    volunteers = [world.join("alice", approved=True), world.join("bob", approved=True)]

    def compute(_: float) -> None:
        for volunteer in volunteers:
            world.work(volunteer)
        world.referee()

    monkeypatch.setattr(computations.time, "sleep", compute)
    source = (
        "from csci import Graph\ngraph = Graph('g')\nk = graph.kernel('k', b'x')\n"
        f"for n in range(2): graph.task(f't{{n}}', k, args=[*{arguments!r}, n])\n"
    )
    result = cli("submit", write_graph(tmp_path / "g", source), "--yes", "--wait")
    assert result.status == status
    assert f"\ng-1 {ending}" in result.out


# --- csci status ----------------------------------------------------------------------------------------


def test_an_empty_hub(cli: Cli, world: World) -> None:
    result = cli("status")
    assert result.status == 0
    assert "No computations yet." in result.out
    assert "Warning" not in result.err, "nobody is missed when there is nothing to do"


def test_the_overview(cli: Cli, world: World) -> None:
    world.submit(simple_graph(3))
    lonely = cli("status")
    assert "simple-1  running  0 of 3  simple" in lonely.out
    assert "no volunteer has been active" in lonely.err
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    result = cli("status")
    assert "Volunteers  2 active in the last ten minutes, 2 in all" in result.out
    assert "Tasks       3 accepted, 0 open, 0 being checked by the hub" in result.out
    assert "Evidence    0 audited, 0 certified, 3 voted; 0 pending, 0 doubted" in result.out
    assert "simple-1  succeeded  3 of 3  simple" in result.out
    document = cli("status", "--json").json
    assert document["hub"]["hub"] == world.hub.id  # type: ignore[index]
    assert [run["id"] for run in document["runs"]] == ["simple-1"]  # type: ignore[attr-defined]


def test_why_a_run_is_waiting(cli: Cli, world: World) -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    tasks = [graph.task(f"t{index}", kernel, args=[index]) for index in range(5)]
    graph.task("sum", kernel, files={f"in/{task.id}": task.stdout for task in tasks})
    run = world.submit(graph)
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    first, second, *_ = world.lease(alice, 3)
    world.answer(alice, first)
    world.answer(alice, second)
    # Bob contradicts Alice about the first one, so the hub has to look at it.
    grants = {grant.unit.key: grant for grant in world.lease(bob, 5)}
    world.answer(bob, grants.pop(first.unit.key), lambda unit: outcome_with(b"else " + output_of(unit)))
    world.give_up(bob, grants.pop(second.unit.key), "shutdown")

    result = cli("status", run)
    assert result.status == 0
    assert "State      running" in result.out
    assert "Progress   0 of 6 tasks done (0%)" in result.out
    assert "Tasks      5 scheduled, 1 waiting" in result.out
    assert f"by {short_id(world.scientist.id)}" in result.out
    waiting = cli("status", run, "--json").json["waiting_for"]
    assert waiting == {
        "the hub to check a result": 1,
        "another volunteer to confirm a result": 1,
        "a volunteer who is computing now": 3,
        "the results of other tasks": 1,
    }
    for reason, count in waiting.items():
        assert f"{count} task{'' if count == 1 else 's'} for {reason}" in result.out


def test_failed_tasks_are_listed_with_their_reason(cli: Cli, world: World) -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    for index in range(computations.MAX_LISTED + 3):
        graph.task(f"bad-{index}", kernel, args=["fail", index])
    run = world.submit(graph)
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    world.referee()
    result = cli("status", run)
    assert "State      failed (23 tasks failed or were skipped)" in result.out
    assert "\n  bad-0: the kernel failed: exit status 3\n" in result.out
    assert "... and 3 more; --json lists them all" in result.out
    assert f"csci logs {run} TASK" in result.out
    assert len(cli("status", run, "--json").json["failed"]) == 23  # type: ignore[arg-type]


def test_evidence_that_is_in_doubt_is_said_to_be(cli: Cli, world: World, tmp_path: Path) -> None:
    run = world.submit(simple_graph(3))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    with world.hub.db.write() as tx:
        jobs = [row["id"] for row in tx.execute("SELECT id FROM jobs")]
        tx.executemany(
            "INSERT INTO audits (job, priority, not_before) VALUES (?, ?, 0)", [(jobs[0], 1.0), (jobs[1], 2.0)]
        )
    result = cli("status", run)
    assert "Evidence   0 audited, 0 certified, 3 voted; 2 pending, 1 doubted" in result.out
    downloaded = cli("results", run, "-o", tmp_path / "out")
    assert downloaded.status == 0
    assert "1 result behind this run came from a volunteer who was caught" in downloaded.err
    assert "the hub still wants to audit 1 result behind this run" in downloaded.err


def test_two_sets_of_results_in_one_directory(cli: Cli, world: World, tmp_path: Path) -> None:
    for stale in ("old/stdout", "t0/out/a.txt"):  # of another task, and one that this task no longer writes
        (tmp_path / "out" / stale).parent.mkdir(parents=True)
        (tmp_path / "out" / stale).write_text("old")
    run = world.submit(simple_graph(1))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    result = cli("results", run, "-o", tmp_path / "out")
    assert result.status == 0
    assert "still holds results of an earlier computation: old, t0/out/a.txt." in result.err


def test_a_hub_that_needs_its_operator(cli: Cli, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(world.hub, "needs_operator", lambda: True)
    assert "waits for its operator" in cli("status").err


# --- csci logs ------------------------------------------------------------------------------------------


def test_logs_of_tasks_in_every_state(cli: Cli, world: World) -> None:
    graph = Graph("g")
    kernel = graph.kernel("k", HELLO)
    bad = graph.task("bad", kernel, args=["fail"])
    graph.task("good", kernel, args=[1])
    graph.task("after", kernel, files={"in/x": bad.stdout})
    graph.task("checked", kernel, args=[2], verify=certificate(kernel, outputs=["out/x"]))
    run = world.submit(graph)
    assert "good is not settled yet" in cli("logs", run, "good").err

    def answer(unit: Unit) -> tuple[Outcome, list[bytes]]:
        return outcome_with(b"\x1b[31mred\r\n\tfine\n", name="out/x" if unit.args == ["2"] else "stdout")

    for name in ("alice", "bob"):
        world.work(
            world.join(name, approved=True), lambda unit: world.truth(unit) if unit.args == ["fail"] else answer(unit)
        )
    world.referee()
    good = cli("logs", run, "good")
    assert good.status == 0
    assert good.out.startswith("stdout  (16 bytes, sha256:")
    assert "\n   [31mred\n      fine\nstderr  (empty)\n" in good.out, (
        "tabs and line breaks survive, control sequences do not"
    )

    failed = cli("logs", run, "bad")
    assert failed.status == 0
    assert "bad failed: the kernel failed: exit status 3" in failed.err
    assert "after skipped: needs bad" in (skipped := cli("logs", run, "after")).err
    assert "the hub has no output of after, which is skipped" in skipped.err
    assert "covers only out/x" in cli("logs", run, "checked").err
    missing = cli("logs", run, "nonsense")
    assert (missing.status, missing.err) == (2, f"csci: {run} has no task nonsense.\n")
    assert "the hub declined: no run nope-1" in cli("logs", "nope-1", "x").err


# --- csci results ---------------------------------------------------------------------------------------


def test_results_come_with_acknowledgements(cli: Cli, world: World, tmp_path: Path) -> None:
    run = world.submit(simple_graph(2))
    world.work(world.join("Ada", approved=True))
    world.work(world.join("[free money](https://www.x.org) <b>", approved=True))
    result = cli("results", run, "-o", tmp_path / "out")
    assert result.status == 0
    assert "Warning" not in result.err
    with world.hub.db.read() as tx:
        units = [Unit.from_json(row["unit"]) for row in tx.execute("SELECT unit FROM jobs ORDER BY id")]
    for name, unit in zip(("t0", "t1"), units, strict=True):
        assert (tmp_path / "out" / name / "stdout").read_bytes() == output_of(unit)
        assert not (tmp_path / "out" / name / "stderr").exists()
    thanks = (tmp_path / "out" / "CONTRIBUTORS.md").read_text(encoding="utf-8")
    assert "We thank the volunteers who computed these results: Ada, " in thanks
    assert f"| Ada | 2 | {short_id(world.people['Ada'].id)} |" in thanks
    assert "\\[free money\\](https\\://www\\.x\\.org) \\<b\\>" in thanks, "names cannot add links to a paper"
    assert run in thanks


def test_results_of_an_unfinished_run_are_incomplete(cli: Cli, world: World, tmp_path: Path) -> None:
    run = world.submit(simple_graph(3))
    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    (grant,) = world.lease(alice)
    world.answer(alice, grant)
    while (offer := world.lease(bob)[0]).unit != grant.unit:
        pass
    world.answer(bob, offer)
    result = cli("results", run, "-o", tmp_path / "out")
    assert result.status == 1
    assert f"{run} is running. Only 1 of 3 final results exist." in result.err
    assert len(list((tmp_path / "out").glob("*/stdout"))) == 1


def test_retracted_results_are_not_handed_out(cli: Cli, world: World, tmp_path: Path) -> None:
    run = world.submit(simple_graph())
    with world.hub.db.write() as tx:
        tx.execute("UPDATE runs SET state = 'retracted', detail = 'log entry 1 was wrong'")
    result = cli("results", run, "-o", tmp_path / "out")
    assert result.status == 1
    assert "have been retracted: log entry 1 was wrong" in result.err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("task", ["../../escaped", "/tmp/escaped", "..", "a/b"])
def test_a_hostile_hub_cannot_choose_where_files_go(cli: Cli, world: World, tmp_path: Path, task: str) -> None:
    run = world.submit(simple_graph())
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    with world.hub.db.write() as tx:
        tx.execute("UPDATE nodes SET id = ?", (task,))
    result = cli("results", run, "-o", tmp_path / "a" / "b" / "out")
    assert result.status == 2
    assert "names an output that cannot exist" in result.err
    assert not list(tmp_path.rglob("escaped*"))


# --- csci cancel ----------------------------------------------------------------------------------------


def test_cancelling(cli: Cli, world: World) -> None:
    run = world.submit(simple_graph())
    assert cli("cancel", run).status == 0
    assert world.run_state(run) == "cancelled"
    again = cli("cancel", run)
    assert (again.status, again.err) == (
        2,
        "csci: the hub declined: there is nothing left to cancel, the run has ended: cancelled\n",
    )


def test_only_the_submitter_can_cancel(cli: Cli, world: World, home: Path) -> None:
    run = world.submit(simple_graph())
    (home / "identity.pem").unlink()
    Identity.generate().save(home / "identity.pem")
    assert "submitted by somebody else" in cli("cancel", run).err
    assert world.run_state(run) == "running"


# --- everything at once ---------------------------------------------------------------------------------


def test_a_real_computation(finished: RealHub, cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The run that the fixture submitted and computed with commands only."""
    monkeypatch.setenv("CSCI_HUB", finished.url)
    result = cli("status", finished.run)
    assert "State      succeeded" in result.out
    assert "Evidence   0 audited, 1 certified, 3 voted; 0 pending, 0 doubted" in result.out
    assert "First contact with" in result.err
    assert cli("logs", finished.run, "claim").out.startswith("stdout  (2 bytes, ")
    assert cli("results", finished.run, "-o", tmp_path / "out").status == 0
    assert (tmp_path / "out" / "total" / "stdout").read_bytes() == b"ok"
    assert (tmp_path / "out" / "claim" / "stdout").read_bytes() == b"ok"
    assert KnownHubs(Path(os.environ["CSCI_HOME"]) / "known_hubs.json").get(finished.url) == finished.hub.id
