"""The Ising example against exact results, and the exact bits that every platform has to reproduce."""

from __future__ import annotations

import csv
import math
import runpy
import statistics
import xml.etree.ElementTree as ET
from collections import Counter
from fractions import Fraction
from pathlib import Path

import pytest

from csci.canonical import digest_bytes
from csci.dag import resolve
from csci.loader import load_graph
from csci.runtime.engine import Execution, execute
from tests.conftest import run_wasm, shared_engine

EXAMPLE = Path(__file__).parents[2] / "examples" / "ising"
KERNELS = EXAMPLE / "kernels"
ISING, CURVE = (KERNELS / "ising.wasm").read_bytes(), (KERNELS / "curve.wasm").read_bytes()

SMALL = {"size": "4", "temperatures": "3", "seeds": "8", "sweeps": "20000"}
# The outcome of the last task of that run. Every platform must reproduce it. It changes only if a kernel does.
GOLDEN_OUTCOME = "sha256:3f6e75d139126558bd0489e27b954f187e3d1e40c8b90395a9ba346f89cdc464"

Sums = dict[str, int]


@pytest.fixture(scope="module")
def small() -> dict[str, Execution]:
    """Every task of the graph with the parameters SMALL, executed in this process instead of a sandbox."""
    graph = load_graph(EXAMPLE / "graph.py", SMALL)
    plan, blobs = graph.plan(), dict(graph.blobs)
    done: dict[str, Execution] = {}
    for name in plan.order:
        outcomes = {task: execution.outcome for task, execution in done.items()}
        unit = resolve(plan.nodes[name], plan.manifest.runtime, outcomes)
        files = {path: blobs[digest] for path, digest in unit.files.items()}
        done[name] = execute(unit, blobs[unit.kernel], files, engine=shared_engine(unit.limits.memory_bytes))
        blobs |= {digest_bytes(data): data for data in done[name].outputs.values()}
    return done


def read_sums(execution: Execution) -> Sums:
    lines = execution.outputs["out/run.txt"].decode().splitlines()
    return {name: int(value) for name, value in map(str.split, lines) if name != "temperature"}


def assert_agrees(runs: list[Sums], name: str, exact: float) -> None:
    """The average per sweep is within 4 standard errors of ``exact``, and these are small enough to mean something.

    With 8 runs, chance alone exceeds that in one check out of 200. As the seeds are fixed, it can only happen when the
    kernel or the parameters change. Try other seeds before suspecting the physics.
    """
    means = [run[name] / run["sweeps"] for run in runs]
    mean, error = statistics.fmean(means), statistics.stdev(means) / math.sqrt(len(means))
    assert error < 0.02 * exact
    assert abs(mean - exact) < 4 * error, f"{name}: {mean} +- {error}, exact {exact}"


# --- physics --------------------------------------------------------------------------------------------------------


def test_4x4_lattice_agrees_with_enumeration(small: dict[str, Execution]) -> None:
    """All 65536 states of the small lattice can be listed, which gives every average exactly."""
    states: Counter[tuple[int, int]] = Counter()
    for state in range(1 << 16):  # one bit per spin, four bits per row
        right = state >> 1 & 0x7777 | (state & 0x1111) << 3
        below = state >> 4 | (state & 0x000F) << 12
        broken_bonds = (state ^ right).bit_count() + (state ^ below).bit_count()
        states[broken_bonds, abs(2 * state.bit_count() - 16)] += 1
    assert states[0, 16] == 2, "the two ground states"

    for temperature in (1.5, 2.5, 3.5):
        weights = {state: count * math.exp(-2 * state[0] / temperature) for state, count in states.items()}
        total = sum(weights.values())
        runs = [read_sums(small[f"T{temperature:.4f}-{run}"]) for run in range(1, 9)]
        assert_agrees(runs, "broken_bonds", sum(w * broken for (broken, _), w in weights.items()) / total)
        for name, power in (("abs_m", 1), ("m2", 2), ("m4", 4)):
            assert_agrees(runs, name, sum(w * m**power for (_, m), w in weights.items()) / total)


def test_32x32_lattice_agrees_with_theory() -> None:
    def simulate(temperature: str) -> list[Sums]:
        return [read_sums(run_wasm(ISING, args=["32", temperature, str(seed), "100", "1000"])) for seed in range(8)]

    # At T = 2 a lattice of this size cannot be told from an infinite one: Onsager's magnetisation is 0.9113 per spin.
    assert_agrees(simulate("2.0"), "abs_m", 1024 * 0.9113194)
    # At the critical temperature it can. The energy per site is -sqrt(2) - 0.6224 / 32 rather than -sqrt(2):
    # A. E. Ferdinand and M. E. Fisher, Phys. Rev. 185, 832 (1969).
    energy = -math.sqrt(2) - 0.6224 / 32
    assert_agrees(simulate("2.269185"), "broken_bonds", 1024 * (energy + 2) / 2)


def test_largest_lattice_does_not_overflow() -> None:
    """At T = 0.1 no spin ever turns against its neighbours, so every sum is known. That of M^4 takes 74 bits."""
    runs = [run_wasm(ISING, args=["512", "0.1", seed, "0", "3"]) for seed in ("1", "2")]
    for run in runs:
        assert run.outputs["out/run.txt"].decode().splitlines()[5:] == [
            "broken_bonds 0",
            f"abs_m {3 * 2**18}",
            f"m2 {3 * 2**36}",
            f"m4 {3 * 2**72}",
        ]
    curve = run_wasm(CURVE, files={f"in/{n}": run.outputs["out/run.txt"] for n, run in enumerate(runs)})
    row = curve.outputs["out/curve.csv"].decode().splitlines()[1]
    assert row == "0.1,1.000000,0.000000,-2.000000,0.666667,1.000000"


# --- merging --------------------------------------------------------------------------------------------------------


def test_readme_shows_real_results() -> None:
    """The last row of its table. The others come from the same kernels, but all of them together take 15 seconds."""
    nodes = load_graph(EXAMPLE / "graph.py").plan().nodes
    runs = [run_wasm(ISING, args=nodes[f"T3.5000-{run}"].args) for run in (1, 2, 3)]
    curve = run_wasm(CURVE, files={f"in/{n}": run.outputs["out/run.txt"] for n, run in enumerate(runs)})
    row = curve.outputs["out/curve.csv"].decode().splitlines()[1]
    assert row.startswith("3.5,")
    assert f"    {row}\n" in (EXAMPLE / "README.md").read_text(encoding="utf-8")


def test_curve_follows_from_the_sums(small: dict[str, Execution]) -> None:
    """Recompute the table from the integers in the run files with exact fractions."""
    table = list(csv.DictReader(small["curve"].outputs["out/curve.csv"].decode().splitlines()))
    assert [row["temperature"] for row in table] == ["1.5", "2.5", "3.5"]
    for row in table:
        temperature = float(row["temperature"])
        runs = [read_sums(small[f"T{temperature:.4f}-{run}"]) for run in range(1, 9)]
        magnetisations = [Fraction(run["abs_m"], 16 * run["sweeps"]) for run in runs]
        broken_bonds, m2, m4 = (
            statistics.mean(Fraction(run[name], run["sweeps"]) for run in runs) for name in ("broken_bonds", "m2", "m4")
        )
        expected = {
            "abs_m": statistics.mean(magnetisations),
            "abs_m_stderr": math.sqrt(statistics.variance(magnetisations) / 8),
            "energy": 2 * broken_bonds / 16 - 2,
            "binder": 1 - m4 / (3 * m2**2),
            "exact_m": (1 - math.sinh(2 / temperature) ** -4) ** 0.125 if temperature < 2.269 else 0,
        }
        for column, value in expected.items():
            assert float(row[column]) == pytest.approx(float(value), abs=6e-7), column


def test_golden_outcome(small: dict[str, Execution]) -> None:
    curve = small["curve"]
    assert curve.outcome.digest == GOLDEN_OUTCOME, curve.outputs["out/curve.csv"].decode()


def test_chart_is_well_formed(small: dict[str, Execution]) -> None:
    root = ET.fromstring(small["curve"].outputs["out/curve.svg"])  # noqa: S314 - this is our own output
    svg = "{http://www.w3.org/2000/svg}"
    assert [title.text for title in root.iterfind(f"{svg}g/{svg}title")] == [
        "T = 1.5: |m| = 0.9860 ± 0.0002",
        "T = 2.5: |m| = 0.7657 ± 0.0007",
        "T = 3.5: |m| = 0.4894 ± 0.0007",
    ]


def run_file(seed: int, **changes: object) -> bytes:
    """What ising.c writes, with made-up sums."""
    fields = {"size": 4, "temperature": "2.5", "seed": seed, "equilibration": 10, "sweeps": 100}
    fields |= {"broken_bonds": 500, "abs_m": 1200 + seed, "m2": 16000, "m4": 3000000}
    return "".join(f"{name} {value}\n" for name, value in (fields | changes).items()).encode()


def test_file_names_do_not_matter() -> None:
    contents = [run_file(seed, temperature=temperature) for seed in (1, 2, 3) for temperature in ("2.5", "10", "9.5")]
    forwards = run_wasm(CURVE, files={f"in/{n}": data for n, data in enumerate(contents)})
    backwards = run_wasm(CURVE, files={f"in/{n}": data for n, data in enumerate(reversed(contents))})
    assert forwards.outcome.status == "ok"
    assert forwards.outputs == backwards.outputs
    rows = forwards.outputs["out/curve.csv"].decode().splitlines()[1:]
    assert [row.split(",")[0] for row in rows] == ["2.5", "9.5", "10"]


def test_nearly_equal_temperatures() -> None:
    """The labels below the chart are then so close together that counting up their multiples in a double gets stuck."""
    runs = [run_file(seed, temperature=temperature) for seed in (1, 2) for temperature in ("10", "9.999999999999999")]
    assert run_wasm(CURVE, files={f"in/{n}": data for n, data in enumerate(runs)}).outcome.status == "ok"


@pytest.mark.parametrize(
    ("files", "complaint"),
    [
        ([], "no runs"),
        ([run_file(1)], "a single run at temperature 2.5"),
        ([run_file(1), run_file(1)], "share a seed"),
        ([run_file(1), run_file(2, sweeps=200)], "must be the same in all runs"),
        ([run_file(1), run_file(2, size=5)], "must be the same in all runs"),
        ([run_file(1), run_file(2)[:-1]], "expected the line 'm4 ...'"),  # cut short, perhaps in the middle of a number
        ([run_file(1), run_file(2) + b"m6 0\n"], "expected nothing after m4"),
        ([run_file(1), run_file(2, abs_m=1601)], "abs_m cannot be '1601'"),  # 16 spins times 100 sweeps are 1600
        # The mean of M^2 is at least the square of the mean of |M|, 12.02^2, and M^2 at most 16 |M|. Likewise for M^4.
        ([run_file(1), run_file(2, m2=14000)], "m2 cannot be '14000'"),
        ([run_file(1), run_file(2, m2=20000)], "m2 cannot be '20000'"),
        ([run_file(1), run_file(2, m4=2500000)], "m4 cannot be '2500000'"),
        ([run_file(1), run_file(2, m4=5000000)], "m4 cannot be '5000000'"),
        ([run_file(1), run_file(2, m4=2**128 + 1)], "m4 cannot be"),
        ([run_file(1), run_file(2, broken_bonds=-1)], "broken_bonds cannot be '-1'"),
        ([run_file(1), run_file(2, temperature="nan")], "temperature cannot be 'nan'"),
        ([run_file(1, abs_m=0, m2=0, m4=0), run_file(2, abs_m=0, m2=0, m4=0)], "too few sweeps"),
    ],
)
def test_curve_refuses_unusable_runs(files: list[bytes], complaint: str) -> None:
    execution = run_wasm(CURVE, files={f"in/{n}": data for n, data in enumerate(files)})
    assert (execution.outcome.reason, execution.outcome.exit_code) == ("exit", 1)
    assert complaint in execution.outputs["stderr"].decode()


# --- interfaces -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "complaint"),
    [
        ("32 2.0 1 10", "usage"),
        ("32 2.0 1 10 10 10", "usage"),
        ("2 2.0 1 10 10", "SIZE"),
        ("513 2.0 1 10 10", "SIZE"),
        ("32x 2.0 1 10 10", "SIZE"),
        ("32 0 1 10 10", "TEMPERATURE"),
        ("32 -2.0 1 10 10", "TEMPERATURE"),
        ("32 2.0.0 1 10 10", "TEMPERATURE"),
        ("32 0x2 1 10 10", "TEMPERATURE"),
        ("32 nan 1 10 10", "TEMPERATURE"),
        ("32 2.0 -1 10 10", "SEED"),
        ("32 2.0 18446744073709551616 10 10", "SEED"),
        ("32 2.0 1  10", "EQUILIBRATION"),  # an empty argument
        ("32 2.0 1 10 0", "SWEEPS"),
    ],
)
def test_ising_refuses_bad_arguments(args: str, complaint: str) -> None:
    execution = run_wasm(ISING, args=args.split(" "))
    assert (execution.outcome.reason, execution.outcome.exit_code) == ("exit", 1)
    assert complaint in execution.outputs["stderr"].decode()


@pytest.mark.parametrize(("sweeps", "discarded"), [("100", "200"), ("10000", "1000")])
def test_runs_forget_how_they_started(sweeps: str, discarded: str) -> None:
    """On a 512 x 512 lattice that takes up to 200 sweeps.

    After only 10, the next 100 would give |m| = 0.188 +- 0.005 at T = 2.41 instead of 0.020. The error bar is no
    warning, because all runs start out alike.
    """
    nodes = load_graph(EXAMPLE / "graph.py", {"sweeps": sweeps}).manifest().nodes
    assert {node.args[3] for node in nodes if node.id != "curve"} == {discarded}


def test_adding_seeds_keeps_earlier_results() -> None:
    """A hub never computes the same unit twice, so asking for more seeds later only costs the new ones."""

    def simulations(seeds: str) -> set[bytes]:
        nodes = load_graph(EXAMPLE / "graph.py", {"seeds": seeds}).manifest().nodes
        return {node.to_canonical() for node in nodes if node.id != "curve"}

    few, many = simulations("3"), simulations("5")
    assert (len(few), len(many)) == (36, 60)
    assert few < many


@pytest.mark.parametrize(("name", "value"), [("size", 2), ("temperatures", 1), ("seeds", 1), ("sweeps", 99)])
def test_graph_refuses_bad_parameters(name: str, value: int) -> None:
    graph = runpy.run_path(str(EXAMPLE / "graph.py"))["graph"]
    with pytest.raises(ValueError, match=f"{name} must be from .* not {value}"):
        graph(**{name: value})


def test_random_numbers_match_published_values(tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    from csci.kernels import build

    (tmp_path / "ising.c").write_bytes((KERNELS / "ising.c").read_bytes())
    (tmp_path / "print.c").write_text("""
        #define main simulate
        #include "ising.c"
        #undef main
        int main(void) {
          seed_generator(1234567);
          for (int i = 0; i < 4; i++) printf("%llu ", state[i]);
          for (int i = 0; i < 4; i++) state[i] = i + 1;
          for (int i = 0; i < 6; i++) printf("%llu ", random_bits());
        }
    """)
    build([tmp_path / "print.c"], tmp_path / "print.wasm")
    printed = [int(number) for number in run_wasm((tmp_path / "print.wasm").read_bytes()).outputs["stdout"].split()]
    # splitmix64 as listed by Rosetta Code. xoshiro256** as in the tests of Rust's rand_xoshiro, from the authors' code.
    assert printed[:4] == [6457827717110365317, 3203168211198807973, 9817491932198370423, 4593380528125082431]
    assert printed[4:] == [11520, 0, 1509978240, 1215971899390074240, 1216172134540287360, 607988272756665600]


@pytest.mark.parametrize("name", ["ising", "curve"])
def test_kernels_are_built_from_the_published_source(name: str, tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    from csci.kernels import build

    build([KERNELS / f"{name}.c"], tmp_path / "rebuilt.wasm")
    assert (tmp_path / "rebuilt.wasm").read_bytes() == (KERNELS / f"{name}.wasm").read_bytes()
