from __future__ import annotations

from collections.abc import Mapping
from itertools import combinations, product
from pathlib import Path

import pytest

from csci.blobs import BlobStore
from csci.kernels import build
from csci.loader import LoadError, load_graph
from csci.local import run_graph
from csci.runtime.engine import Execution
from tests.conftest import run_wasm

EXAMPLE = Path(__file__).parents[2] / "examples" / "folding"
KERNELS = EXAMPLE / "kernels"
FOLD, CHECK, BEST = ((KERNELS / f"{name}.wasm").read_bytes() for name in ("fold", "check", "best"))

SEQUENCE = "HPHPPHHPHPPHPHHPPHPH"
# Its two folds of energy -9, the same shape followed from either end: the sequence is a palindrome.
OPTIMA = {"RUULDLULLDRDRDLDRRU", "RUULDLULULDDRDLDRRU"}
STEPS = {"R": 1, "U": 1j, "L": -1, "D": -1j}

# Must be the same on every platform. An outcome includes the number of instructions executed, so the one of "fold"
# would change if a single step of the search were decided differently.
GOLDEN_FOLD = "sha256:1c8c6d663afc8eeca38143cca06d5d9f31fc8dd5a439e27f0f4d54b06d17aeca"
GOLDEN_BEST = "sha256:36b7f22d4bd3621de387ac7732a27b7c5a72a1ce6ac592bd1e5c6db99933d910"


# --- the model, straight from its definition and independent of the kernels ------------------------------


def energy(sequence: str, moves: str) -> int:
    """Also defined for moves that are not a fold because the chain runs into itself."""
    sites = [sum((STEPS[move] for move in moves[:i]), 0j) for i in range(len(sequence))]
    return -sum(
        sequence[i] == sequence[j] == "H" and j - i > 1 and abs(sites[i] - sites[j]) == 1
        for i, j in combinations(range(len(sequence)), 2)
    )


def all_folds(sequence: str, contacts: int) -> dict[str, int]:
    """Every fold with at least that many contacts, found by trying them all.

    A partial fold is given up only if the rest of the chain cannot make enough contacts any more. Each H can touch at
    most two residues before it, as bonds take two of the four sites around it, or three if it is the end of the chain.
    """
    last = len(sequence) - 1
    to_come = [sum(2 + (j == last) for j in range(i, last + 1) if sequence[j] == "H") for i in range(last + 2)]
    residue_at = {0j: 0}
    found = {}

    def extend(site: complex, moves: str, made: int) -> None:
        i = len(moves) + 1
        if made + to_come[i] < contacts:
            return
        if i > last:
            found[moves] = -made
            return
        for move in "R" if i == 1 else "RULD" if "U" in moves else "RU":
            target = site + STEPS[move]
            if target not in residue_at:
                touched = [residue_at.get(target + step, i) for step in STEPS.values()]
                new = sum(sequence[i] == sequence[j] == "H" for j in touched if j < i - 1)
                residue_at[target] = i
                extend(target, moves + move, made + new)
                del residue_at[target]

    extend(0j, "", 0)
    return found


def test_minus_9_cannot_be_beaten() -> None:
    """The optimum published for this protein (Shmygelska & Hoos, BMC Bioinformatics 6:30, table 1), proved again."""
    assert all_folds(SEQUENCE, contacts=9) == dict.fromkeys(OPTIMA, -9)


# --- running the kernels ---------------------------------------------------------------------------------


def claim(moves: str, sequence: str = SEQUENCE, states: object = None) -> bytes:
    """A fold file. It states the true energy unless told otherwise."""
    stated = energy(sequence, moves) if states is None else states
    return f"sequence {sequence}\nmoves {moves}\nenergy {stated}\n".encode()


def fold(*args: object) -> Execution:
    return run_wasm(FOLD, args=[str(arg) for arg in args])


def check(claimed: bytes | None, *args: str) -> Execution:
    return run_wasm(CHECK, args=args, files={} if claimed is None else {"claim/out/fold.txt": claimed})


def best(files: Mapping[str, bytes], *args: str) -> Execution:
    return run_wasm(BEST, args=args, files={f"in/{name}": data for name, data in files.items()})


def assert_refused(execution: Execution, exit_code: int, message: str) -> None:
    assert (execution.outcome.reason, execution.outcome.exit_code) == ("exit", exit_code)
    assert message in execution.outputs["stderr"].decode()


@pytest.mark.parametrize("name", ["fold", "check", "best"])
def test_committed_kernels_are_built_from_their_source(name: str, tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    build([KERNELS / f"{name}.c"], tmp_path / "rebuilt.wasm")
    assert (tmp_path / "rebuilt.wasm").read_bytes() == (KERNELS / f"{name}.wasm").read_bytes()


def test_the_default_run_finds_an_optimum(tmp_path: Path) -> None:
    graph = load_graph(EXAMPLE / "graph.py")
    store = BlobStore(tmp_path)
    for blob in graph.blobs.values():
        store.put(blob)
    results = run_graph(graph.plan(), store, jobs=4)
    assert {name: result.detail for name, result in results.items() if result.state != "done"} == {}
    outcome = results["best"].outcome
    assert outcome is not None
    assert store.get(outcome.outputs["out/fold.txt"]) in {claim(moves) for moves in OPTIMA}
    assert store.get(outcome.outputs["stdout"]).decode() in (EXAMPLE / "README.md").read_text(encoding="utf-8")
    assert outcome.digest == GOLDEN_BEST


def test_search_is_the_same_everywhere() -> None:
    assert fold(SEQUENCE, 0, 1000).outcome.digest == GOLDEN_FOLD


@pytest.mark.parametrize(
    ("sequence", "seed", "sweeps", "at_most"),
    [
        ("HHPPHPPHPPHPPHPPHPPHPPHH", 0, 1000, -9),  # the next two proteins in that table and their optima
        ("PPHPPHHPPPPHHPPPPHHPPPPHH", 8, 1000, -8),
        ("H" * 250, 2**64 - 1, 20, -1),
        ("PPHPP", 1, 50, 0),
        ("HH", 1, 1, 0),
    ],
)
def test_searches_pass_the_check(sequence: str, seed: int, sweeps: int, at_most: int) -> None:
    found = fold(sequence, seed, sweeps).outputs["out/fold.txt"]
    assert int(found.split()[-1]) <= at_most
    assert check(found, sequence).outcome.status == "ok"


# --- the checker against liars ---------------------------------------------------------------------------


def test_the_checker_accepts_exactly_the_folds() -> None:
    """All 16 ways to go on after a first step to the right, each with the energy it would have if it were allowed."""
    everything = {"R" + second + third for second, third in product("RULD", repeat=2)}
    accepted = {moves for moves in everything if check(claim(moves, "HHHH"), "HHHH").outcome.status == "ok"}
    assert accepted == all_folds("HHHH", contacts=0).keys() == {"RRR", "RRU", "RUR", "RUU", "RUL"}


GOOD = "RUULDLULULDDRDLDRRU"
NOT_THE_SEQUENCE = "the first line is not the sequence that was asked for"
NOT_THE_ENERGY = "after the 19 moves there must be a line 'energy -9' and nothing else"


@pytest.mark.parametrize(
    ("complaint", "tampered"),
    [
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states=-10), id="energy-too-good"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states=-8), id="energy-too-bad"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states=9), id="energy-without-sign"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states="-09"), id="energy-with-zero-in-front"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states="-9.0"), id="energy-with-decimals"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states=-9 - 2**32), id="energy-that-overflows-to-the-right-one"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD, states=""), id="energy-left-out"),
        pytest.param(NOT_THE_SEQUENCE, claim(GOOD, "H" * 20), id="protein-that-folds-better"),
        pytest.param(NOT_THE_SEQUENCE, claim(GOOD[:-1], SEQUENCE[:-1]), id="protein-too-short"),
        pytest.param(NOT_THE_SEQUENCE, claim(GOOD + "U", SEQUENCE + "P"), id="protein-too-long"),
        pytest.param(NOT_THE_SEQUENCE, claim(GOOD, SEQUENCE.lower(), states=-9), id="protein-in-lower-case"),
        pytest.param("residues 2 and 4 are on the same site", claim("R" + "UD" * 9), id="all-residues-in-three-piles"),
        pytest.param("residues 1 and 5 are on the same site", claim("RULD" + GOOD[4:]), id="chain-crosses-itself"),
        pytest.param("move 1 of 19 is missing or not one of R", claim("ULLDRDLDLDRRULURUUL"), id="rotated"),
        pytest.param("move 2 of 19 is missing or not one of RU", claim("RDDLULDLDLUURULURRD"), id="reflected"),
        pytest.param("move 19 of 19 is missing", claim(GOOD[:-1], states=-9), id="move-missing"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD + "R", states=-9), id="move-too-many"),
        pytest.param("move 4 of 19", claim(GOOD, states=-9).replace(b"RUUL", b"RUUX"), id="move-unknown"),
        pytest.param("move 4 of 19", claim(GOOD, states=-9).replace(b"RUUL", b"RUU\0"), id="move-is-a-zero-byte"),
        pytest.param("there is no out/fold.txt", None, id="no-file"),
        pytest.param(NOT_THE_SEQUENCE, b"", id="empty-file"),
        pytest.param("move 13 of 19 is missing", claim(GOOD)[:48], id="cut-off-in-the-moves"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD)[:-1], id="cut-off-before-the-last-line-break"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD) + b"\n", id="blank-line-after-the-end"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD) + b"\0", id="zero-byte-after-the-end"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD) * 2, id="two-claims"),
        pytest.param(NOT_THE_ENERGY, claim(GOOD) + bytes(5_000_000), id="huge-file"),
        pytest.param(NOT_THE_SEQUENCE, claim(GOOD).replace(b"\n", b"\r\n"), id="windows-line-breaks"),
        pytest.param(NOT_THE_SEQUENCE, b"\xef\xbb\xbf" + claim(GOOD), id="byte-order-mark"),
        pytest.param("the second line is not a list of moves", claim(GOOD).replace(b"moves", b"Moves"), id="label"),
    ],
)
def test_the_checker_rejects_tampered_claims(complaint: str, tampered: bytes | None) -> None:
    verdict = check(tampered, SEQUENCE)
    assert_refused(verdict, 1, f"rejected: {complaint}")
    assert verdict.outcome.fuel < 10**6, "a claim, however large, must not cost the hub much"


def test_the_untampered_claim_is_accepted() -> None:
    assert check(claim(GOOD), SEQUENCE).outcome.status == "ok"


# --- bad arguments and inputs ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "usage: fold SEQUENCE SEED SWEEPS"),
        ([SEQUENCE, "1", "1", "1"], "usage: fold SEQUENCE SEED SWEEPS"),
        (["", "1", "1"], "SEQUENCE must be 2 to 250 letters, each H or P"),
        (["H", "1", "1"], "SEQUENCE must be 2 to 250 letters, each H or P"),
        (["H" * 251, "1", "1"], "SEQUENCE must be 2 to 250 letters, each H or P"),
        (["HPhp", "1", "1"], "SEQUENCE must be 2 to 250 letters, each H or P"),
        ([SEQUENCE, "", "1"], "SEED must be a whole number"),
        ([SEQUENCE, "-1", "1"], "SEED must be a whole number"),
        ([SEQUENCE, "1x", "1"], "SEED must be a whole number"),
        ([SEQUENCE, str(2**64), "1"], "SEED must be a whole number"),
        ([SEQUENCE, "1", " 5"], "SWEEPS must be a whole number"),
        ([SEQUENCE, "1", "1e3"], "SWEEPS must be a whole number"),
        ([SEQUENCE, "1", "0"], "SWEEPS must be at least 1"),
    ],
)
def test_the_search_refuses_bad_arguments(args: list[str], message: str) -> None:
    assert_refused(fold(*args), 2, message)


@pytest.mark.parametrize("args", [[], ["HPX"], ["H"], ["H" * 251], [SEQUENCE, SEQUENCE]])
def test_the_checker_accepts_nothing_when_misused(args: list[str]) -> None:
    assert_refused(check(claim(GOOD), *args), 2, "cannot check: ")


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("sequence", "HPX"),
        ("sequence", "H"),
        ("sequence", "H" * 251),
        ("seeds", "0"),
        ("seeds", "10001"),
        ("sweeps", "0"),
    ],
)
def test_the_graph_refuses_bad_parameters(name: str, value: str) -> None:
    with pytest.raises(LoadError, match=r"must be (from 1 to 10000|2 to 250 letters)"):
        load_graph(EXAMPLE / "graph.py", {name: value})


def test_the_summary_does_not_depend_on_file_names() -> None:
    first, second = (claim(moves) for moves in sorted(OPTIMA))
    straight = claim("R" * 19)
    summary = best({"a": first, "b": straight, "c": second, "d": first})
    assert summary.outputs["out/fold.txt"] == first
    assert b"     -9      3          2\n      0      1          1\n" in summary.outputs["stdout"]
    assert best({"a": second, "b": first, "c": first, "d": straight}).outputs == summary.outputs


@pytest.mark.parametrize(
    ("files", "args", "message"),
    [
        ({}, [], "expected 1 to 10000 folds"),
        ({"a": claim(GOOD)}, ["x"], "unexpected argument 'x'"),
        ({"a": b"sequence HP\n"}, [], "/in/a is not a fold"),
        ({"a": claim(GOOD)[:-1]}, [], "/in/a is not a fold"),  # cut short, perhaps in the middle of the number
        ({"a": claim(GOOD) * 2}, [], "/in/a is not a fold"),
        ({"a": claim(GOOD, states=-9 - 2**32)}, [], "/in/a is not a fold"),  # -9 in 32 bits
        ({"a": claim(GOOD), "misplaced/b": claim(GOOD)}, [], "/in/misplaced is not a fold"),
        ({"a": claim(GOOD), "b": claim("RUL", "HHHH")}, [], "/in/b is a fold of a different sequence"),
        ({"a": claim("RU", "HHHH", states=0)}, [], "/in/a has unusable moves"),
        ({"a": claim("RUL", "HHHH").replace(b"L", b"X")}, [], "/in/a has unusable moves"),
    ],
)
def test_the_summary_refuses_bad_input(files: dict[str, bytes], args: list[str], message: str) -> None:
    assert_refused(best(files, *args), 1, message)
