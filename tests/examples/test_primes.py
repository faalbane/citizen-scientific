from __future__ import annotations

from bisect import bisect_left
from functools import cache
from itertools import pairwise
from math import isqrt
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from csci.blobs import BlobStore
from csci.kernels import build
from csci.loader import LoadError, load_graph
from csci.local import run_graph
from csci.runtime.engine import Execution
from tests.conftest import run_wasm

EXAMPLE = Path(__file__).parents[2] / "examples" / "primes"
KERNELS = EXAMPLE / "kernels"
SIEVE = (KERNELS / "sieve.wasm").read_bytes()
MERGE = (KERNELS / "merge.wasm").read_bytes()

# Published in the OEIS: record gaps (A002386, A005250), primes (A006880), twin pairs (A007508), last prime (A003618).
BELOW_A_MILLION = b"""\
range 0 1000000
gap 1 after 2
gap 2 after 3
gap 4 after 7
gap 6 after 23
gap 8 after 89
gap 14 after 113
gap 18 after 523
gap 20 after 887
gap 22 after 1129
gap 34 after 1327
gap 36 after 9551
gap 44 after 15683
gap 52 after 19609
gap 72 after 31397
gap 86 after 155921
gap 96 after 360653
gap 112 after 370261
gap 114 after 492113
primes 78498
twins 8169
first 2
last 999983
"""

# Must be the same on every platform. An outcome includes the number of instructions executed. The one of "total" says
# nothing about how many the sieves needed, so one of those is listed too.
GOLDEN = {
    "sieve-3": "sha256:5eadf14ac0fd802207c3eda4121a179a89423cf23e06b2335705e92230d146c0",
    "total": "sha256:54446055d15fe5a8d949ea4d2544f2a60ab1e93e21afbb1534bd3895fe22538b",
}

LIMIT = 150_000  # how far the reference below reaches: more than two of the blocks that sieve.c works in


@cache
def primes() -> list[int]:
    """By definition instead of by sieving, to have nothing in common with the kernel."""
    return [n for n in range(2, LIMIT) if all(n % divisor for divisor in range(2, isqrt(n) + 1))]


def summary(lo: int, hi: int) -> bytes:
    """What the kernels must print for [lo, hi)."""
    found = primes()[bisect_left(primes(), lo) : bisect_left(primes(), hi)]
    gaps = [(q - p, p) for p, q in pairwise(found)]
    lines, widest = [f"range {lo} {hi}"], 0
    for gap, prime in gaps:
        if gap > widest:
            widest = gap
            lines.append(f"gap {gap} after {prime}")
    first, last = (found[0], found[-1]) if found else (0, 0)
    lines += [f"primes {len(found)}", f"twins {sum(gap == 2 for gap, _ in gaps)}", f"first {first}", f"last {last}"]
    return "\n".join([*lines, ""]).encode()


def sieve(*args: object, **limits: int) -> Execution:
    return run_wasm(SIEVE, args=[str(arg) for arg in args], **limits)


def merge(*summaries: bytes) -> Execution:
    files = {f"in/{index}": data for index, data in enumerate(summaries)}
    return run_wasm(MERGE, args=[f"/{path}" for path in files], files=files)


def assert_refused(execution: Execution, message: str) -> None:
    assert (execution.outcome.reason, execution.outcome.exit_code) == ("exit", 1)
    assert message in execution.outputs["stderr"].decode()
    assert execution.outputs["stdout"] == b""


@pytest.mark.parametrize("name", ["sieve", "merge"])
def test_committed_kernels_are_built_from_their_source(name: str, tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    build([KERNELS / f"{name}.c"], tmp_path / "rebuilt.wasm")
    assert (tmp_path / "rebuilt.wasm").read_bytes() == (KERNELS / f"{name}.wasm").read_bytes()


def test_published_values_and_golden_outcomes(tmp_path: Path) -> None:
    graph = load_graph(EXAMPLE / "graph.py", {"limit": "1e6", "segments": "4", "fan_in": "2"})
    store = BlobStore(tmp_path)
    for blob in graph.blobs.values():
        store.put(blob)
    results = run_graph(graph.plan(), store, jobs=2)
    outcomes = {name: result.outcome for name, result in results.items() if result.outcome is not None}
    assert outcomes.keys() == results.keys(), [result.detail for result in results.values()]
    assert store.get(outcomes["total"].outputs["stdout"]) == BELOW_A_MILLION
    assert {name: outcomes[name].digest for name in GOLDEN} == GOLDEN


def test_readme_shows_the_output_of_the_default_run() -> None:
    """The result does not depend on the number of segments, so a single one will do here."""
    output = sieve(0, 10**8).outputs["stdout"].decode()
    assert f"```\n{output}```" in (EXAMPLE / "README.md").read_text(encoding="utf-8")


def test_published_values_far_from_zero() -> None:
    """Where a 32-bit slip would show, up to the largest HI and within the limits that graph.py sets."""
    kilogap = sieve(1693182318746371, 1693182318747504)  # the first gap above 1000: OEIS A002386, A005250
    assert kilogap.outputs["stdout"].splitlines() == [
        b"range 1693182318746371 1693182318747504",
        b"gap 1132 after 1693182318746371",
        b"primes 2",
        b"twins 0",
        b"first 1693182318746371",
        b"last 1693182318747503",
    ]
    # The largest prime of 16 digits: OEIS A003618.
    top = sieve(10**16 - 63, 10**16, fuel=10**10, memory_bytes=150 * 2**20)
    assert top.outputs["stdout"].splitlines() == [
        b"range 9999999999999937 10000000000000000",
        b"primes 1",
        b"twins 0",
        b"first 9999999999999937",
        b"last 9999999999999937",
    ]


def test_work_per_number_stays_the_same_far_from_zero() -> None:
    """The fuel limit in graph.py relies on it: 100 instructions per number, on top of what it takes to start."""
    hi, count = 10**14, 10**7
    start_up = sieve(hi - 1, hi).outcome.fuel
    assert sieve(hi - count, hi).outcome.fuel - start_up < 50 * count


@settings(max_examples=20, deadline=None)
@given(st.integers(0, LIMIT - 1), st.integers(1, LIMIT))
@example(0, LIMIT)
@example(0, 1)
@example(1, 1)
@example(2, 1)
@example(9, 1)
@example(114, 13)  # no prime at all
def test_sieve_agrees_with_trial_division(lo: int, size: int) -> None:
    hi = min(lo + size, LIMIT)
    assert sieve(lo, hi).outputs["stdout"] == summary(lo, hi)


@settings(max_examples=20, deadline=None)
@given(st.sets(st.integers(0, 2000), min_size=2, max_size=40).map(sorted))
@example(list(range(1001)))  # a range for every number, so every gap spans several and most contain no prime
def test_merge_undoes_any_cut(cuts: list[int]) -> None:
    """Merging what sieve prints for the pieces gives what sieve prints for the whole.

    Applied once per merge, from the leaves up, this makes the result of a reduction tree independent of its shape.
    """
    pieces = [summary(lo, hi) for lo, hi in pairwise(cuts)]
    assert merge(*pieces).outputs["stdout"] == summary(cuts[0], cuts[-1])


@pytest.mark.parametrize(("segments", "fan_in"), [(1, 8), (8, 8), (9, 8), (16, 8), (7, 2), (1000, 7)])
def test_every_tree_covers_the_range_once(segments: int, fan_in: int) -> None:
    params = {"limit": "1000003", "segments": str(segments), "fan_in": str(fan_in)}
    plan = load_graph(EXAMPLE / "graph.py", params).plan()
    ranges: dict[str, tuple[int, int]] = {}
    for name in plan.order:
        node = plan.nodes[name]
        if not node.files:
            lo, hi = map(int, node.args)
        else:
            parts = [ranges[path.removeprefix("/in/")] for path in node.args]
            assert len(parts) <= fan_in
            assert all(left[1] == right[0] for left, right in pairwise(parts)), "merge would refuse this order"
            lo, hi = parts[0][0], parts[-1][1]
        ranges[name] = lo, hi
    assert plan.sinks == ["total"]
    assert ranges["total"] == (0, 1000003)


@pytest.mark.parametrize(
    "params", [{"segments": "0"}, {"limit": "5", "segments": "6"}, {"limit": str(10**16 + 1)}, {"fan_in": "1"}]
)
def test_impossible_graphs_are_refused(params: dict[str, str]) -> None:
    with pytest.raises(LoadError, match="must satisfy"):
        load_graph(EXAMPLE / "graph.py", params)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "usage"),
        (["1", "2", "3"], "usage"),
        (["", "10"], "whole numbers"),
        (["-1", "10"], "whole numbers"),
        ([" 1", "10"], "whole numbers"),
        (["1", "10x"], "whole numbers"),
        (["1", "1e3"], "whole numbers"),
        (["5", "5"], "LO must be less than HI"),
        (["0", "10000000000000001"], "must not exceed 10^16"),
        (["0", "18446744073709551626"], "must not exceed 10^16"),  # 2^64 + 10
    ],
)
def test_sieve_refuses_bad_arguments(args: list[str], message: str) -> None:
    assert_refused(sieve(*args, fuel=10**8), message)  # if it accepts them after all, do not wait for the result


@pytest.mark.parametrize("mebibytes", [4, 12, 18])  # too little for the first, second or third of its tables
def test_sieve_reports_lack_of_memory(mebibytes: int) -> None:
    execution = sieve(0, 10**14, memory_bytes=mebibytes * 2**20)
    assert execution.outcome.reason == "trap:unreachable"
    assert b"ran out of memory; raise the task's memory limit" in execution.outputs["stderr"]


@pytest.mark.parametrize(
    "ranges",
    [
        [(0, 10), (11, 20)],  # a number is missing
        [(0, 10), (9, 20)],  # a number would count twice
        [(0, 10), (0, 10)],
        [(10, 20), (0, 10)],
    ],
)
def test_merge_refuses_ranges_that_are_not_neighbours(ranges: list[tuple[int, int]]) -> None:
    assert_refused(merge(*(summary(lo, hi) for lo, hi in ranges)), "but the range before it ends at")


def test_merge_refuses_missing_input() -> None:
    assert_refused(run_wasm(MERGE), "usage")
    assert_refused(run_wasm(MERGE, args=["/in/nothing"]), "cannot open")


@pytest.mark.parametrize(
    ("lo", "hi", "old", "new"),
    [
        (0, 100, b"last 97\n", b"last 97"),  # cut short
        (0, 100, b"last 97\n", b""),
        (0, 100, b"last 97\n", b"last 97\n\n"),
        (0, 100, b"\n", b"\r\n"),
        (0, 100, b"primes 25", b"primes 025"),
        (0, 100, b"primes 25", b"primes +25"),
        (0, 100, b"range 0 100", b"range 0 18446744073709551716"),  # 2^64 + 100
        (0, 100, b"range 0 100", b"range 3 100"),  # the first prime is outside
        (0, 100, b"last 97", b"last 100"),
        (0, 100, b"primes 25", b"primes 0"),
        (0, 100, b"primes 25", b"primes 1"),
        (0, 100, b"primes 25", b"primes 97"),  # more than there are numbers from 2 to 97
        (0, 100, b"twins 8", b"twins 25"),
        (0, 100, b"gap 1 after 2\n", b""),  # the first gap is always a record
        (0, 100, b"gap 6 after 23", b"gap 4 after 23"),  # no wider than the record before
        (0, 100, b"gap 6 after 23", b"gap 6 after 5"),  # overlaps the one before
        (0, 100, b"gap 8 after 89", b"gap 9 after 89"),  # ends beyond the last prime
        (2, 4, b"gap 1 after 2\n", b""),
        (10, 12, b"first 11", b"first 10"),  # one prime cannot be both
        (10, 12, b"primes 1", b"gap 1 after 11\nprimes 1"),
        (0, 3, b"first 2\nlast 2", b"first 1\nlast 1"),
        (24, 29, b"range 24 29", b"range 24 24"),
        (24, 29, b"range 24 29", b"range 29 24"),
        (24, 29, b"twins 0", b"twins "),
        (24, 29, b"twins 0", b"twins 1"),  # there is no prime here, so nothing else either
        (24, 29, b"first 0", b"first 25"),
        (24, 29, b"last 0", b"last 25"),
        (24, 29, b"primes 0", b"gap 2 after 25\nprimes 0"),
    ],
)
def test_merge_refuses_damaged_summaries(lo: int, hi: int, old: bytes, new: bytes) -> None:
    damaged = summary(lo, hi).replace(old, new)
    assert damaged != summary(lo, hi)
    assert_refused(merge(damaged), "/in/0: ")


def test_merge_refuses_more_records_than_can_exist() -> None:
    """The numbers fit together here, so only the limit protects the table that merge.c keeps them in."""
    gaps, prime = [], 2
    for width in range(1, 1026):
        gaps.append(f"gap {width} after {prime}")
        prime += width
    text = "\n".join(["range 0 1000000", *gaps, "primes 1026", "twins 0", "first 2", f"last {prime}", ""])
    assert_refused(merge(text.encode()), "too many record gaps")
