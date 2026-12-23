"""The documentation makes claims. The ones a machine can check are checked here."""

from __future__ import annotations

import re
import shlex
import shutil
import sys
import tomllib
from pathlib import Path
from typing import get_args

import pytest
from starlette.routing import Route

import csci
from csci import kernels
from csci.blobs import BlobStore
from csci.bundle import BundleIndex
from csci.cli.parser import build_parser
from csci.evidence import MAX_VOTES
from csci.hub.app import MANIFEST_BODY, create_app
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.graphs import MAX_NODE_BYTES
from csci.loader import load_graph, parse_params
from csci.local import run_graph
from csci.model import (
    MAX_ARG_CHARS,
    MAX_ARGS,
    MAX_FILES,
    MAX_GUEST_PATH,
    MAX_NODES,
    CertificatePolicy,
    Limits,
    Manifest,
    Model,
    QuorumPolicy,
)
from csci.protocol import (
    HubInfo,
    LeaseGrant,
    LeaseReply,
    LeaseRequest,
    Platform,
    RegisterRequest,
    ReleaseReason,
    ReleaseRequest,
    VoteRequest,
)
from csci.runtime import abi
from csci.runtime.sandbox import memory_needed
from csci.text import is_plain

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
    locked = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]
    assert [item["version"] for item in locked if item["name"] == project["name"]] == [csci.__version__], "run uv lock"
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
    page = (ROOT / "docs" / "kernels.md").read_text(encoding="utf-8")
    (limit,) = re.findall(r"^csci run graph\.py -p limit=(\S+)$", page, re.MULTILINE)
    parts = results_of(tmp_path / "graph.py", limit=limit)
    n = int(float(limit))
    # With a larger limit, the numbers do not fit into 64 bits, and the first thing that newcomers compute is wrong.
    assert sum(int(part["out/sum.txt"]) for part in parts.values()) == (n - 1) * n * (2 * n - 1) // 6


EXAMPLE_PAGES = sorted(ROOT.glob("examples/*/README.md"))


@pytest.mark.parametrize("page", EXAMPLE_PAGES, ids=lambda page: page.parent.name)
def test_a_new_hub_accepts_what_the_examples_suggest_to_submit(page: Path) -> None:
    commands = re.findall(r"^    csci submit (\S+)((?: -p \S+)*)", page.read_text(encoding="utf-8"), re.MULTILINE)
    assert commands
    config = HubConfig()
    for path, options in commands:
        params = parse_params(re.findall(r"-p (\S+)", options))
        if params.get("sequence") == "...":
            params["sequence"] = "HP" * 32
        graph = load_graph(ROOT / path, params).plan()
        for node in graph.nodes.values():
            checker = [node.policy.checker.limits] if isinstance(node.policy, CertificatePolicy) else []
            for limits in (node.limits, *checker):
                assert limits.fuel <= config.max_fuel
                assert limits.memory_bytes <= config.referee_memory_bytes


# --- docs/protocol.md -----------------------------------------------------------------------------------

PROTOCOL = (ROOT / "docs" / "protocol.md").read_text(encoding="utf-8")
VOLUNTEERING = (ROOT / "docs" / "volunteering.md").read_text(encoding="utf-8")


def test_the_protocol_page_lists_the_characters_that_are_refused() -> None:
    """Another verifier that is off by one character calls an honest bundle malformed, or a malformed one fine."""
    (text,) = re.findall(r"^\"Characters\" are Unicode code points\..*?\n\n", PROTOCOL, re.MULTILINE | re.DOTALL)
    refused: set[int] = set()
    for first, last in re.findall(r"U\+([0-9A-F]+)(?:\s+to\s+U\+([0-9A-F]+))?", text):
        refused |= set(range(int(first, 16), int(last or first, 16) + 1))
    assert refused == {code for code in range(sys.maxunicode + 1) if not is_plain(chr(code))}


def test_the_protocol_page_states_the_limits_that_apply() -> None:
    def bounds(model: type[Model], field: str) -> tuple[int, int]:
        found = {type(limit).__name__: limit for limit in model.model_fields[field].metadata}
        if "MinLen" in found:
            return found["MinLen"].min_length, found["MaxLen"].max_length
        return found["Ge"].ge, found["Le"].le

    rows = dict(re.findall(r"^\| (`[^|]*?|paths of files) \| (.*) \|$", PROTOCOL, re.MULTILINE))
    expected = {
        "`nodes`": f"1 to {MAX_NODES:,}. A hub accepts up to {MAX_NODE_BYTES // 2**20} MiB for each and "
        f"{MANIFEST_BODY // 2**20} MiB for the whole",
        "`kernels`": "{} to {:,} of".format(*bounds(Manifest, "kernels")),
        "`args`": f"up to {MAX_ARGS:,}, each up to {MAX_ARG_CHARS:,} characters",
        "`env`": f"up to {MAX_ARGS:,}. ",
        "`files`": f"up to {MAX_FILES:,}, ",
        "paths of files": f"up to {MAX_GUEST_PATH:,} characters",
        "`fuel`": "1 to 10^15",
        "`memory_bytes`": "65,536 to 2^32",
        "`output_bytes`": "0 to 2^30",
        "`quorum`": "{} to {}".format(*bounds(QuorumPolicy, "quorum")),
        "`outputs` of a policy": "{} to {}, ".format(*bounds(CertificatePolicy, "outputs")),
        "`votes`, `dissent`": f"up to {MAX_VOTES} ",
    }
    for row, beginning in expected.items():
        assert rows[row].startswith(beginning), row
    assert bounds(Limits, "fuel") == (1, 10**15)
    assert bounds(Limits, "memory_bytes") == (65_536, 2**32)
    assert bounds(Limits, "output_bytes") == (0, 2**30)


def test_the_pages_state_how_much_memory_a_task_takes() -> None:
    """Hub and harness reckon with the same numbers, or volunteers get tasks that they have to give back."""
    text = r"A task needs (\d+) MiB, its memory limit, (\d+) times the size of its kernel, ([\d.]+) times that of its input"
    (numbers,) = re.findall(text + r" files and ([\d.]+) times its output limit", PROTOCOL)
    base, kernel, inputs, outputs = map(float, numbers)
    limits = Limits(memory_bytes=10**8, output_bytes=10**6)
    expected = base * 2**20 + 10**8 + kernel * 10**5 + inputs * 10**7 + outputs * 10**6
    assert memory_needed(limits, 10**5, 10**7) == expected
    (small, python) = re.findall(r"Each needs (\d+) MiB more than its author allows it, or (\d+) MiB if", VOLUNTEERING)[
        0
    ]
    assert memory_needed(Limits(), 100_000) - Limits().memory_bytes == pytest.approx(int(small) * 2**20, rel=0.02)
    interpreter, library = 28_920_176, 9_822_077  # see csci.python
    assert memory_needed(Limits(), interpreter, library) - Limits().memory_bytes == pytest.approx(
        int(python) * 2**20, rel=0.02
    )


def test_the_protocol_page_names_everything_that_can_be_sent() -> None:
    for words in (Platform, ReleaseReason):
        for word in get_args(words):
            assert f"`{word}`" in PROTOCOL
    for model in (
        HubInfo,
        RegisterRequest,
        LeaseRequest,
        LeaseGrant,
        LeaseReply,
        ReleaseRequest,
        VoteRequest,
        BundleIndex,
    ):
        for name, field in model.model_fields.items():
            assert re.search(rf"\b{field.alias or name}\b", PROTOCOL), f"{model.__name__}.{name}"


def test_the_protocol_page_lists_every_path(tmp_path: Path) -> None:
    Hub.create(tmp_path / "hub", "A hub")
    hub = Hub(tmp_path / "hub")
    try:
        routes = [route for route in create_app(hub).routes if isinstance(route, Route)]
    finally:
        hub.close()
    offered = {
        (method, re.sub(r"\{\w+\}", "{}", route.path))
        for route in routes
        for method in (route.methods or set()) - {"HEAD"}
        if route.path.startswith("/v1/")
    }
    listed = set()
    for row in re.findall(r"^\| `(?:GET|PUT|POST) /.*? \|", PROTOCOL, re.MULTILINE):
        method = row[3:].split()[0]
        listed |= {(method, re.sub(r"\{\w+\}", "{}", path)) for path in re.findall(r"(/v1/[^` ]+)`", row)}
    assert listed == offered
