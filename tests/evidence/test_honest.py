"""What verification says about honest bundles, at every level it can reach."""

from __future__ import annotations

import pytest

from csci import Graph, Limits
from csci.model import Outcome, Policy, Unit
from tests.evidence.conftest import Bench
from tests.evidence.forge import (
    ALICE,
    BOB,
    CAROL,
    HUB,
    SCIENTIST,
    SMALL,
    TRACE,
    Forge,
    Served,
    chain,
    factoring,
    u32,
)


def test_a_chain_of_tasks(bench: Bench) -> None:
    parts = Forge().run(chain(4))
    report = bench.verify(parts)
    assert (report.verdict, report.exit_code) == ("proven", 0)
    assert set(report.levels.values()) == {"recomputed"}
    assert (report.title, report.submitter, report.hub) == ("A chain of tasks", SCIENTIST.id, HUB.id)
    assert [(result.task, result.name) for result in report.results] == [("t3", "stderr"), ("t3", "stdout")]
    assert parts.blobs[report.results[1].digest].startswith(b"kernel\x003\0kernel\x002\0")
    assert report.results[1].size == len(parts.blobs[report.results[1].digest])
    # Whoever recomputed everything does not have to know the hub.
    assert bench.verify(parts, hub_key=None).verdict == "proven"


def test_certificates(bench: Bench) -> None:
    parts = Forge().run(factoring(91))
    report = bench.verify(parts)
    assert (report.verdict, report.levels) == ("proven", {"factor": "rechecked", "report": "recomputed"})
    assert "A checker shows that a result is valid, not that the task's own kernel produced it" in report.summary()
    report = bench.verify(parts, replay="all")
    assert (report.verdict, report.levels) == ("proven", {"factor": "recomputed", "report": "recomputed"})
    assert "checker" not in report.summary()


def test_nothing_is_executed_without_being_asked(bench: Bench) -> None:
    parts = Forge().run(chain(3))
    report = bench.verify(parts, replay=0)
    assert (report.verdict, report.exit_code, report.count("signed")) == ("consistent", 0, 3)
    assert not bench.attempts
    report = bench.verify(parts, replay=0, hub_key=None)
    assert (report.verdict, report.exit_code) == ("unproven", 2), "anybody can make a hub and volunteers"
    report = bench.verify(parts, replay=2)
    assert (report.count("recomputed"), report.count("signed")) == (2, 1)


def test_which_tasks_are_looked_at_cannot_be_foreseen(bench: Bench) -> None:
    parts = Forge().run(chain(2))
    chosen = {
        next(task for task, level in bench.verify(parts, replay=1).levels.items() if level == "recomputed")
        for _ in range(25)
    }
    assert chosen == {"t0", "t1"}  # misses one of them once in 17 million times


@pytest.mark.parametrize("voters", [(), (ALICE,)])
def test_receipts_that_only_the_hub_vouches_for(bench: Bench, voters: tuple[object, ...]) -> None:
    """The referee settled these tasks by itself, or overruled everybody except for one."""
    parts = Forge().run(chain(2), voters=voters)  # type: ignore[arg-type]
    report = bench.verify(parts, replay=0)
    assert (report.verdict, report.levels) == ("unproven", {"t0": "hub_only", "t1": "hub_only"})
    assert bench.verify(parts).verdict == "proven", "and are therefore the first to be recomputed"


def test_doubtful_results_come_first(bench: Bench) -> None:
    forge = Forge()

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        votes = [forge.vote(who, unit, policy, outcome) for who in (ALICE, BOB)]
        other = forge.lie(outcome, b"something else")
        if unit.args == ["3"]:
            return forge.accept(unit, policy, outcome, votes, [forge.vote(CAROL, unit, policy, other)])
        return forge.accept(unit, policy, outcome, votes[:1] if unit.args == ["5"] else votes)

    parts = forge.run(chain(8), accept=accept)
    for _ in range(5):
        report = bench.verify(parts, replay=2)
        assert [task for task, level in report.levels.items() if level == "recomputed"] == ["t3", "t5"]
    report = bench.verify(parts, replay=0)
    assert (report.disputed, report.verdict) == (1, "unproven")


def test_results_with_a_certificate_come_last(bench: Bench) -> None:
    parts = Forge().run(factoring())
    assert bench.verify(parts, replay=0).levels == {"factor": "rechecked", "report": "signed"}
    assert bench.verify(parts, replay=1).levels == {"factor": "rechecked", "report": "recomputed"}
    assert bench.verify(parts, replay=2).levels == {"factor": "recomputed", "report": "recomputed"}


def test_results_of_an_earlier_run(bench: Bench) -> None:
    forge = Forge()
    forge.run(chain(2))
    report = bench.verify(forge.run(chain(4)))
    assert (report.verdict, report.predating) == ("proven", 2)
    assert "2 results were already in the hub's log before this computation was submitted." in report.summary()


def test_results_of_an_earlier_run_under_other_limits(bench: Bench) -> None:
    """Raising a limit changes no result, so the hub does not ask for the work again."""
    forge = Forge()

    def graph(**limits: int) -> Graph:
        graph = Graph("limits")
        graph.task("t", graph.kernel("k", TRACE), limits=Limits(**{**SMALL.model_dump(), **limits}))
        return graph

    old = forge.run(graph())
    receipt = old.index["nodes"]["t"]
    for limits, fits in [
        ({"fuel": 10**9}, True),
        ({"output_bytes": 2**20}, True),
        ({"output_bytes": 2**17 - 1}, False),  # it printed 7 bytes, but nobody knows what it left in /tmp
        ({"fuel": 100}, False),
        ({"memory_bytes": 2**22}, False),  # which the kernel could have noticed
    ]:
        manifest = graph(**limits).manifest()
        parts = forge.parts(manifest, forge.submit(manifest), {"t": receipt})
        report = bench.verify(parts, replay="all")
        assert report.verdict == ("proven" if fits else "failed"), limits
        assert fits or report.problems == ["the receipt for task t is for different work"]


def test_a_retraction_elsewhere_does_no_harm(bench: Bench) -> None:
    forge = Forge()
    other = forge.run(factoring(15), lies={"factor": u32(4)})
    forge.retract(other.index["nodes"]["factor"])
    parts = forge.run(chain(2))
    assert parts.index["retracted"] == [1]
    assert bench.verify(parts, online=Served(forge)).verdict == "proven"
