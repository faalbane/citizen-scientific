"""The reader's own computer can be unable, unreliable or badly configured. None of that is anybody else's fault."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import replace
from typing import Any

import pytest

from csci import Graph, Limits
from csci.blobs import BlobError, BlobStore
from csci.local import execute_unit
from csci.model import CHALLENGE_ENV, Manifest, Outcome, Policy, Unit
from csci.runtime.errors import HostError
from csci.runtime.sandbox import SandboxResult
from csci.verify import AUTO_REPLAY_FUEL, SANDBOX_FUEL
from tests.conftest import SPIN
from tests.evidence.conftest import Bench
from tests.evidence.forge import ALICE, BOB, BOTTOMLESS, SMALL, Forge, chain, execute_here, factoring

Fault = Callable[[SandboxResult], SandboxResult]


def wrong(number: int) -> Fault:
    """A result with flipped bits in it."""

    def spoil(result: SandboxResult) -> SandboxResult:
        outcome = Outcome.from_wire({**result.execution.outcome.to_wire(), "status": "failed", "exit_code": number})
        return replace(result, execution=replace(result.execution, outcome=outcome))

    return spoil


def fine(result: SandboxResult) -> SandboxResult:
    return result


def computer(*faults: Fault, then: Fault = fine) -> Callable[..., SandboxResult]:
    """A computer that has these faults one after the other."""
    left: Iterator[Fault] = iter(faults)
    return lambda unit, blobs, **_: next(left, then)(execute_here(unit, blobs))


def unable(error: Exception) -> Callable[..., SandboxResult]:
    """A computer that cannot run anything."""

    def execute(*_: object, **__: object) -> SandboxResult:
        raise error

    return execute


def with_fuel(claims: dict[str, int], kernel: bytes, voters: tuple[Any, ...] = (ALICE, BOB)) -> Any:
    """Independent tasks whose receipts state how long they take, truthfully or not."""
    graph, forge = Graph("claims"), Forge()
    for name in claims:
        graph.task(
            name, graph.kernel(name, kernel), args=[name], limits=Limits(**{**SMALL.model_dump(), "fuel": 10**12})
        )

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        outcome = outcome.model_copy(update={"fuel": claims[unit.args[0]]})
        return forge.accept(unit, policy, outcome, [forge.vote(who, unit, policy, outcome) for who in voters])

    return forge.run(graph, compute=forge.silence, accept=accept)


# --- unreliable -------------------------------------------------------------------------------------------


def test_one_wrong_result_accuses_nobody(bench: Bench) -> None:
    parts = Forge().run(chain(1))
    bench.execute = computer(wrong(1))
    report = bench.verify(parts)
    assert (report.verdict, report.levels) == ("proven", {"t0": "recomputed"})
    assert report.problems == ["this computer got two different results for task t0; check it with `csci doctor`"]


def test_results_that_change_every_time_accuse_nobody(bench: Bench) -> None:
    parts = Forge().run(chain(1))
    bench.execute = computer(wrong(1), wrong(2))
    report = bench.verify(parts)
    assert (report.verdict, report.levels) == ("unproven", {"t0": "unchecked"})


def test_a_computer_that_fails_its_self_test_accuses_nobody(bench: Bench) -> None:
    """It is reliably wrong, as with a broken compiler for one kind of processor."""
    parts = Forge().run(chain(1))
    bench.execute = computer(then=wrong(1))
    report = bench.verify(parts)
    assert (report.verdict, report.levels) == ("unproven", {"t0": "unchecked"})
    assert "but fails its self-test" in report.problems[0]


def test_a_healthy_computer_that_insists(bench: Bench) -> None:
    parts = Forge().run(chain(1))
    bench.execute = computer(wrong(1), wrong(1))
    assert bench.verify(parts).problems == ["re-executing task t0 gives a different result"]


def test_a_checker_that_changes_its_mind_proves_nothing(bench: Bench) -> None:
    """Accepting is a single bit. After one contradiction, it could be the acceptance that was the mistake."""
    parts = Forge().run(factoring())
    bench.execute = computer(wrong(1))
    report = bench.verify(parts)
    assert (report.verdict, report.levels) == ("unproven", {"factor": "unchecked", "report": "recomputed"})
    bench.execute = computer(wrong(1), wrong(1))
    assert bench.verify(parts).problems == ["the checker rejects the result of task factor"]


def test_a_checker_never_gets_the_same_challenge_twice(bench: Bench) -> None:
    """Otherwise anybody could search at leisure for a false claim that happens to pass."""
    parts, execute = Forge().run(factoring()), bench.execute
    challenges: list[str] = []

    def note(unit: Unit, *args: Any, **options: Any) -> SandboxResult:
        if CHALLENGE_ENV in unit.env:
            challenges.append(unit.env[CHALLENGE_ENV])
        return execute(unit, *args, **options)

    bench.execute = note
    for _ in range(3):
        assert bench.verify(parts, replay=0).levels["factor"] == "rechecked"
    assert len(set(challenges)) == len(challenges) == 3


# --- unable -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("error", [HostError("timeout", "stopped after 1 s"), BlobError("disk"), OSError(28, "full")])
@pytest.mark.parametrize("false", [None, {"t0": b"false"}])
def test_a_computer_that_cannot_run_anything(bench: Bench, error: Exception, false: dict[str, bytes] | None) -> None:
    bench.execute = unable(error)
    parts = Forge().run(chain(2), lies=false)
    report = bench.verify(parts, replay="all")
    assert (report.verdict, report.exit_code, report.count("unchecked")) == ("unproven", 2, 2)
    assert len(report.problems) == 2


def test_the_reason_is_safe_to_print_and_to_the_point(bench: Bench) -> None:
    bench.execute = unable(HostError("crashed", "Traceback:\n  in \x1b[2J\nMemoryError: \x1b]0;owned\x07"))
    report = bench.verify(Forge().run(chain(1)))
    assert report.problems == ["task t0 could not be run here: MemoryError:  ]0;owned"]


def test_a_kernel_that_cannot_run_here(bench: Bench) -> None:
    """In the real sandbox. How deep a kernel can recurse depends on the processor, so this is no result."""
    bench.execute = execute_unit
    report = bench.verify(with_fuel({"deep": 10**9}, BOTTOMLESS))
    assert (report.verdict, report.levels) == ("unproven", {"deep": "unchecked"})
    assert "stack_overflow" in report.problems[0]


def test_a_computation_for_another_version_of_csci(bench: Bench) -> None:
    bench.execute = execute_unit
    wire = {**chain(2).manifest().to_wire(), "runtime": "csci-wasi-9\x1b[2J"}
    forge = Forge()
    forge.blobs |= chain(2).blobs
    report = bench.verify(forge.run(Manifest.from_wire(wire), compute=forge.silence))
    assert (report.verdict, report.count("unchecked")) == ("unproven", 2)
    assert "needs runtime 'csci-wasi-9\\x1b[2J'" in report.problems[0]


def test_a_certified_kernel_that_cannot_run_here(bench: Bench) -> None:
    """The checker's word still stands, and it is all that is claimed."""

    def execute(unit: Unit, blobs: BlobStore, **options: Any) -> SandboxResult:
        if unit.files.keys() == {"in/n"} and CHALLENGE_ENV not in unit.env:
            raise HostError("timeout", "stopped after 10 s")
        return execute_here(unit, blobs, **options)

    bench.execute = execute
    report = bench.verify(Forge().run(factoring()), replay="all")
    assert (report.verdict, report.levels) == ("proven", {"factor": "rechecked", "report": "recomputed"})
    assert "A checker shows" in report.summary()


# --- how much work it is ------------------------------------------------------------------------------------


def test_calling_a_long_task_short_does_not_make_it_run_for_long(bench: Bench) -> None:
    """The kernel never ends. According to its receipt it takes no time, so nobody would mind running it again."""
    report = bench.verify(with_fuel({"endless": 1000}, SPIN))
    assert report.problems == ["re-executing task endless gives a different result"]
    assert [unit.limits.fuel for unit, _ in bench.attempts[:2]] == [1001, 1001]


def test_what_fits_into_a_minute(bench: Bench) -> None:
    long = AUTO_REPLAY_FUEL * 2 // 5
    bench.execute = unable(HostError("timeout", "stopped after 1 s"))
    report = bench.verify(with_fuel({"a": long, "b": long, "c": long, "huge": 3 * long}, SPIN))
    assert (report.levels["huge"], report.count("signed"), report.count("unchecked")) == ("signed", 2, 2)
    # What only the hub vouches for is worth more than a minute.
    report = bench.verify(with_fuel({"a": long, "huge": 3 * long}, SPIN, voters=()))
    assert report.count("unchecked") == 2


def test_thousands_of_tiny_tasks_take_time_too(bench: Bench) -> None:
    bench.execute = unable(HostError("timeout", "stopped after 1 s"))
    fits = AUTO_REPLAY_FUEL // SANDBOX_FUEL
    report = bench.verify(with_fuel({f"t{number}": 0 for number in range(fits + 50)}, SPIN))
    assert (report.count("unchecked"), report.count("signed")) == (fits, 50)
