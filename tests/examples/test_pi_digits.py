"""The pi-digits example against published digits, and against a formula that has nothing in common with its own."""

from __future__ import annotations

import runpy
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from csci import Graph
from csci.loader import load_graph
from csci.python import PythonKernel
from tests.test_python import execute_all, interpreter  # noqa: F401 - a fixture, requested by name below

EXAMPLE = Path(__file__).parents[2] / "examples" / "pi-digits"
KERNELS = EXAMPLE / "kernels"

# The scripts are ordinary Python, so nearly everything about them can be tested without WebAssembly.
digits_py, join_py = (runpy.run_path(str(KERNELS / name)) for name in ("digits.py", "join.py"))
term, scaled_sum, hex_digits = digits_py["term"], digits_py["scaled_sum"], digits_py["hex_digits"]
join, listing = join_py["join"], join_py["listing"]

# The Blowfish cipher takes its constants from the digits after the point. These are the first ones, its P-array.
BLOWFISH = """
    243F6A88 85A308D3 13198A2E 03707344 A4093822 299F31D0 082EFA98 EC4E6C89 452821E6
    38D01377 BE5466CF 34E90C6C C0AC29B7 C97C50DD 3F84D5B5 B5470917 9216D5D9 8979FB1B
"""

# Outcomes of two tasks of the small run below. Must be the same on every platform.
GOLDEN = {
    "digits-1000": "sha256:eae984468c88033b1bdcb5d29a01526c4e0f59e95c50ed26d12fbb54864063a1",
    "join": "sha256:c0993a8bc4baa22ad34cab7cef0d1677c0f76563eefece22d8848a418166487a",
}


def machin(places: int) -> str:
    """Digits of pi from position 0 on, by Machin's formula of 1706: pi = 16 arctan(1/5) - 4 arctan(1/239)."""
    guard = 16
    one = 16 ** (places + guard)

    def arctan_of_inverse(n: int) -> int:
        total, power, k = 0, one // n, 0
        while power:
            total += (-1) ** k * (power // (2 * k + 1))
            power //= n * n
            k += 1
        return total

    return f"{16 * arctan_of_inverse(5) - 4 * arctan_of_inverse(239) >> 4 * guard:X}"


PI = machin(4000)


def test_published_digits() -> None:
    assert hex_digits(0, 1) == "3"
    assert hex_digits(1, 144) == "".join(BLOWFISH.split())
    # From the table in D. H. Bailey, "The BBP Algorithm for Pi" (2006). Its next entry, 17AF5863EFED8D at position
    # 10**7, takes half a minute.
    millionth = hex_digits(10**6, 128)
    assert millionth.startswith("26C65E52CB4593")

    readme = (EXAMPLE / "README.md").read_text(encoding="utf-8")
    assert listing(1, PI[1:257]) in readme
    assert listing(10**6, millionth) in readme


@settings(deadline=None)
@given(position=st.integers(0, 3000), count=st.integers(1, 300), guard=st.integers(1, 16))
def test_agrees_with_machin(position: int, count: int, guard: int) -> None:
    """Also if it starts with far too few guard digits."""
    assert hex_digits(position, count, guard) == PI[position : position + count]


@settings(deadline=None)
@given(position=st.integers(0, 1000), places=st.integers(4, 60))
def test_the_error_bound_holds(position: int, places: int) -> None:
    low, error = scaled_sum(position, places)
    exact = int(PI[position : position + places], 16)  # rounded down to a whole unit
    assert (exact - low) % 16**places < error < 16**places


def test_term_is_the_published_formula() -> None:
    for k in range(200):
        a, b, c, d = (Fraction(n, 8 * k + m) for n, m in ((4, 1), (2, 4), (1, 5), (1, 6)))
        assert Fraction(*term(k)) == a - b - c - d


@pytest.mark.parametrize("k", [0, 1, 500, 998, 1010])
def test_an_arithmetic_error_shows_up_in_the_overlap(k: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """One wrong unit in one of the terms spoils the end of the block, which is what the next block repeats."""
    monkeypatch.setitem(hex_digits.__globals__, "term", lambda n: (term(n)[0] + (n == k), term(n)[1]))
    wrong = hex_digits(1000, 40)
    assert wrong[-8:] != PI[1032:1040]
    with pytest.raises(ValueError, match="from position 1032 on"):
        join({1000: wrong, 1032: PI[1032:1072]})


def test_join() -> None:
    blocks = {21: PI[21:41], 1: PI[1:21], 11: PI[11:31]}
    assert join(blocks) == PI[1:21], "the block at 21 is only a check"


@pytest.mark.parametrize(
    ("blocks", "message"),
    [
        ({1: "243F6A88"}, "at least two blocks"),
        ({1: "243F6A88", 9: "85A308D3"}, "the block at position 1 ends before the one at 9 begins"),
        ({1: "243F6A88", 7: "8985A308"}, "from position 7 on, one block has 88 and the next one 89"),
        ({1: "243F6A88", 7: "8"}, "one block has 88 and the next one 8"),
    ],
)
def test_join_refuses(blocks: dict[int, str], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        join(blocks)


def test_listing() -> None:
    assert listing(990, "0123456789ABCDEF" * 4 + "0123456789") == (
        " 990  01234567 89ABCDEF 01234567 89ABCDEF 01234567 89ABCDEF 01234567 89ABCDEF\n1054  01234567 89\n"
    )


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ("digits.py", "usage"),
        ("digits.py 1", "usage"),
        ("digits.py 1 8 8", "usage"),
        ("digits.py 1 8x", "usage"),
        ("digits.py 1e3 8", "usage"),
        ("digits.py -1 8", "POSITION must be at least 0"),
        ("digits.py 1 0", "COUNT at least 1"),
        ("join.py 8", "usage"),
    ],
)
def test_bad_arguments_are_refused(command: str, message: str) -> None:
    script, *args = command.split()
    completed = subprocess.run(
        [sys.executable, "-I", KERNELS / script, *args], capture_output=True, text=True, check=False
    )
    assert completed.returncode == 1
    assert message in completed.stderr


@pytest.mark.parametrize("params", [{"start": "-1"}, {"blocks": "0"}, {"digits": "0"}])
def test_bad_parameters_are_refused(params: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="start must be at least 0, blocks and digits at least 1"):
        load_graph(EXAMPLE / "graph.py", params)


@pytest.mark.usefixtures("interpreter")
def test_small_run(monkeypatch: pytest.MonkeyPatch) -> None:
    done = execute_all(load_graph(EXAMPLE / "graph.py", {"start": "1000", "blocks": "2", "digits": "40"}), monkeypatch)
    assert done["join"].outputs["out/pi.txt"].decode() == listing(1000, PI[1000:1080])
    assert {name: done[name].outcome.digest for name in GOLDEN} == GOLDEN


@pytest.mark.usefixtures("interpreter")
def test_blocks_that_disagree_fail_the_task(monkeypatch: pytest.MonkeyPatch) -> None:
    graph = Graph("g")
    files = {"in/a": b"1 243F6A88\n", "in/b": b"7 8985A308\n"}
    PythonKernel(graph).task("join", KERNELS / "join.py", files=files)
    execution = execute_all(graph, monkeypatch)["join"]
    assert execution.outcome.exit_code == 1
    assert execution.outputs.keys() == {"stdout", "stderr"}, "there is no result"
    assert b"from position 7 on, one block has 88 and the next one 89" in execution.outputs["stderr"]


@pytest.mark.usefixtures("interpreter")
def test_a_longer_run_repeats_no_work() -> None:
    """Tasks of the shorter run are found again, unchanged, in the longer one, so a hub already knows their results."""
    shorter, longer = (
        {node.id: node for node in load_graph(EXAMPLE / "graph.py", {"blocks": blocks}).manifest().nodes}
        for blocks in ("1", "3")
    )
    assert shorter.keys() < longer.keys()
    assert all(longer[name] == node for name, node in shorter.items() if name != "join")
