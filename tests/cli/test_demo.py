"""``csci demo``, and where it finds the examples."""

from __future__ import annotations

import os
import re
import signal
import sys
import tomllib
from pathlib import Path

import pytest

from csci import demo, loader
from csci.loader import LoadError, example_path, load_graph
from tests.cli.conftest import process, read_until

ROOT = Path(__file__).parents[2]


@pytest.mark.slow
@pytest.mark.timeout(600)
def test_the_whole_demo(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    # A proxy for the web must not get in the way, and there is no network to need one for.
    environment = {**os.environ, "TMPDIR": str(scratch), "HTTP_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""}
    with process("demo", env=environment) as play:
        output, _ = play.communicate(timeout=500)
    assert play.returncode == 0, output
    assert "Traceback" not in output
    assert re.search(r"Caught: mallory and (ada|grace|alan) disagree about sieve-\d+\. The hub ran it itself", output)
    assert re.search(r"mallory is suspended after \d+ wrong results", output)
    assert re.search(r"primes-1 succeeded, 13 tasks done", output)
    for number in ("664,579", "58,980", "154 after 4,652,353"):
        assert re.search(rf"  {number} +{number} +OEIS", output), "ours next to theirs"
    assert re.search(r"  -9 +-9 +Shmygelska", output)
    assert "PROVEN HERE. This computer re-executed 13 of 13 tasks" in output
    assert output.count("  FAILED: ") == 2
    assert len(re.findall(r"^  .*  csci (doctor|run|hub init)", output, re.MULTILINE)) == 3
    assert list(scratch.iterdir()) == [], "nothing is left behind"


@pytest.mark.slow
@pytest.mark.timeout(300)
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_leaving_early(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    with process("demo", env={**os.environ, "TMPDIR": str(scratch)}) as play:
        read_until(play, "Submitted primes-1")
        play.send_signal(signal.SIGINT)
        rest, _ = play.communicate(timeout=120)
    assert play.returncode == 130
    assert rest.endswith("Interrupted.\n")
    assert list(scratch.iterdir()) == []


@pytest.mark.parametrize(
    ("honest", "false"),
    [
        (b"primes 664579\nlast 9999991\n", b"primes 664579\nlast 9999992\n"),
        (b"energy -9\n", b"energy -10\n"),
        (b"fold-9: 99", b"fold-9: 100"),
        (b"nothing to change", b"nothing to change"),
        (b"", b""),
    ],
)
def test_the_lies_are_small_and_plausible(honest: bytes, false: bytes) -> None:
    assert demo.falsify(honest) == false


def test_examples_are_found_in_a_checkout() -> None:
    assert example_path("primes") == ROOT / "examples" / "primes" / "graph.py"
    with pytest.raises(LoadError, match="no example called 'perpetual-motion'"):
        example_path("perpetual-motion")


def test_examples_are_found_in_an_installed_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    packaged = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]["examples"]
    installed = tmp_path / "site-packages"
    (installed / packaged / "primes").mkdir(parents=True)
    (installed / packaged / "primes" / "graph.py").write_text("")
    monkeypatch.setattr(loader, "__file__", str(installed / "csci" / "loader.py"))
    assert example_path("primes") == installed / packaged / "primes" / "graph.py"


def test_the_parameters_fit_the_examples() -> None:
    primes, folding = load_graph(example_path("primes"), demo.PRIMES), load_graph(example_path("folding"), demo.FOLDING)
    assert f"below {demo.LIMIT:,}" in primes.manifest().title, "the forger looks for this"
    assert len(primes.manifest().nodes) > demo.MIN_STRIKES, "or mallory could not lie often enough"
    assert primes.plan().sinks == ["total"]
    assert folding.plan().sinks == ["best"]
