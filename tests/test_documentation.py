"""The documentation makes claims. The ones a machine can check are checked here."""

from __future__ import annotations

import re
import shlex
import shutil
import tomllib
from pathlib import Path

import pytest

import csci
from csci import kernels
from csci.blobs import BlobStore
from csci.cli.parser import build_parser
from csci.loader import load_graph
from csci.local import run_graph
from csci.runtime import abi

ROOT = Path(__file__).parents[1]
PAGES = sorted([*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *ROOT.glob("examples/*/README.md")])


def anchors(page: Path) -> set[str]:
    """The anchors GitHub derives from headings."""
    found = set()
    for heading in re.findall(r"^#+ (.+)$", page.read_text(encoding="utf-8"), re.MULTILINE):
        text = re.sub(r"[`*]|\[([^\]]*)\]\([^)]*\)", r"\1", heading).strip().lower()
        found.add(re.sub(r"[^\w\- ]", "", text).replace(" ", "-"))
    return found


@pytest.mark.parametrize("page", PAGES, ids=lambda page: str(page.relative_to(ROOT)))
def test_links_lead_somewhere(page: Path) -> None:
    text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.DOTALL)
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if re.match(r"[a-z]+:", target):
            continue
        path, _, anchor = target.partition("#")
        destination = (page.parent / path).resolve() if path else page
        assert destination.exists(), f"{target} does not exist"
        if anchor:
            assert anchor in anchors(destination), f"{target}: no such heading"


def test_versions_agree() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == csci.__version__
    assert f"wasmtime=={abi.ENGINE_VERSION}" in project["dependencies"]
    assert f"## [{csci.__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"\nversion: {csci.__version__}\n" in (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    for page in ("docs/runtime.md", "CHANGELOG.md"):
        assert abi.RUNTIME_ID in (ROOT / page).read_text(encoding="utf-8")


def test_the_odds_in_the_trust_model_are_right() -> None:
    text = (ROOT / "docs" / "trust-model.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| ([\d,]+) \| (\d) \| (\d+) % \| (\d+) % \| (\d+) % \| (\d+) % \|$", text, re.MULTILINE)
    assert len(rows) == 6
    for tasks, quorum, *stated in rows:
        n, k = int(tasks.replace(",", "")), int(quorum)
        for share, percent in zip((0.01, 0.02, 0.05, 0.10), stated, strict=True):
            exact = 100 * (1 - (1 - share**k) ** n)
            assert abs(exact - int(percent)) <= 0.51, (tasks, quorum, share, exact)
    for lies, percent in ((5, 77), (20, 36), (60, 5)):
        assert round(100 * 0.95**lies) == percent
        assert f"{percent} %" in text


def commands(page: Path) -> list[str]:
    """Every csci command a page tells people to type, in a block of its own or in a sentence."""
    text = page.read_text(encoding="utf-8")
    blocks = "\n".join(re.findall(r"^ *```[a-z]*\n(.*?)^ *```$", text, re.MULTILINE | re.DOTALL))
    blocks += "\n" + "\n".join(re.findall(r"^ {4}(csci .*)$", text, re.MULTILINE))
    inline = re.findall(r"`(csci [^`]+)`", re.sub(r"```.*?```", "", text, flags=re.DOTALL))
    printed = re.findall(r"^\s*(?:\$ )?(?:uv run )?(csci .*)$", blocks, re.MULTILINE)
    values = {"$(date +%F)": "today", " KEY": f" ed25519:{'ab' * 32}"}
    found = [command.split("  #")[0] for command in [*printed, *inline]]
    for placeholder, value in values.items():
        found = [command.replace(placeholder, value) for command in found]
    return found


@pytest.mark.parametrize("page", PAGES, ids=lambda page: str(page.relative_to(ROOT)))
def test_commands_exist(page: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for command in commands(page):
        words = shlex.split(command)[1:]
        try:
            build_parser().parse_args(words)
        except SystemExit:
            complaint = capsys.readouterr().err
            # A sentence may name a command without everything it needs.
            assert "the following arguments are required" in complaint, f"{command}: {complaint}"


def code(page: str, language: str) -> str:
    """The first block of code in ``language`` on a page."""
    found = re.search(
        rf"^```{language}\n(.*?)^```$", (ROOT / page).read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL
    )
    assert found is not None
    return found[1]


def results_of(graph_file: Path, **params: str) -> dict[str, dict[str, bytes]]:
    """Run a graph and return what every task wrote."""
    graph = load_graph(graph_file, params)
    store = BlobStore(graph_file.parent / "blobs")
    for data in graph.blobs.values():
        store.put(data)
    found = {}
    for name, result in run_graph(graph.plan(), store, jobs=2).items():
        assert result.state == "done", (name, result.detail, result.message)
        assert result.outcome is not None
        found[name] = {output: store.get(digest) for output, digest in result.outcome.outputs.items()}
    return found


def test_the_graph_in_the_readme(tmp_path: Path) -> None:
    for kernel in ("sieve.wasm", "merge.wasm"):
        shutil.copy(ROOT / "examples" / "primes" / "kernels" / kernel, tmp_path)
    # Scientists start Python in the directory of their graph. A test must not depend on where it is started.
    (tmp_path / "graph.py").write_text(code("README.md", "python").replace('Path("', f'Path(r"{tmp_path}", "'))
    total = results_of(tmp_path / "graph.py")["total"]["stdout"].decode()
    assert "664579" in total and "58980" in total, "primes and twin primes below ten million"


def test_the_first_kernel_and_graph(tmp_path: Path) -> None:
    pytest.importorskip("ziglang")
    (tmp_path / "sum.c").write_text(code("docs/kernels.md", "c"))
    (tmp_path / "graph.py").write_text(code("docs/kernels.md", "python"))
    assert kernels.build([tmp_path / "sum.c"], tmp_path / "sum.wasm") == "", "no warnings"
    parts = results_of(tmp_path / "graph.py", limit="1e4")
    assert sum(int(part["out/sum.txt"]) for part in parts.values()) == sum(n * n for n in range(10**4))
