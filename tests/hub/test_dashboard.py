"""The hub's web page, as far as it can be checked without a browser."""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from collections.abc import Iterator
from html.parser import HTMLParser
from importlib import resources
from pathlib import Path

import httpx
import pytest
from starlette.routing import Match

from csci import Graph, certificate, quorum
from csci.cli.parser import build_parser
from csci.hub import queries
from csci.hub.app import create_app
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import Service, background_hub
from csci.model import Outcome, Unit
from tests.hub.world import World, outcome_with, output_of, simple_graph

STATIC = resources.files("csci.hub").joinpath("static")
TYPES = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}
SOURCES = {name: STATIC.joinpath(name).read_text(encoding="utf-8") for name in TYPES}
SCRIPT = SOURCES["app.js"]


class Page(HTMLParser):
    """Collects what the rules below are about."""

    def __init__(self, source: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.inline: list[str] = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data: str) -> None:
        if self.elements and self.elements[-1][0] in ("script", "style") and data.strip():
            self.inline.append(data)

    def all(self, attribute: str) -> list[str]:
        return [value for _, attrs in self.elements if (value := attrs.get(attribute)) is not None]


PAGE = Page(SOURCES["index.html"])


@pytest.fixture(scope="module")
def hub(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Hub, str]]:
    root = tmp_path_factory.mktemp("hub") / "hub"
    Hub.create(root, "Test hub")
    with background_hub(root, HubConfig(min_free_bytes=0, idle_audits=False)) as running:
        yield running


# --- what is served -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", *(f"/static/{name}" for name in TYPES)])
def test_files_are_served_with_their_type_and_a_strict_policy(hub: tuple[Hub, str], path: str) -> None:
    name = path.rpartition("/")[2] or "index.html"
    answer = httpx.get(hub[1] + path)
    assert answer.status_code == 200
    assert answer.text == SOURCES[name]
    assert answer.headers["Content-Type"] == TYPES[name]
    assert answer.headers["X-Content-Type-Options"] == "nosniff"
    assert answer.headers["Referrer-Policy"] == "no-referrer"
    policy = dict(rule.strip().split(" ", 1) for rule in answer.headers["Content-Security-Policy"].split(";"))
    assert policy["default-src"] == policy["base-uri"] == policy["form-action"] == policy["frame-ancestors"] == "'none'"
    assert policy["script-src"] == policy["style-src"] == policy["connect-src"] == "'self'"


def test_nothing_else_lies_around() -> None:
    assert {entry.name for entry in STATIC.iterdir()} == set(TYPES)


# --- strangers' text stays text -------------------------------------------------------------------------------------------


def test_nothing_is_inline() -> None:
    """The policy would block it, and a page that needs an exception from the policy has lost its protection."""
    for source in (SOURCES["index.html"], SOURCES["favicon.svg"]):
        page = Page(source)
        assert page.inline == []
        assert all(attrs.get("src") for tag, attrs in page.elements if tag == "script")
        assert not [tag for tag, _ in page.elements if tag in ("style", "iframe", "object", "embed", "form", "base")]
        names = {name for _, attrs in page.elements for name in attrs}
        assert not [name for name in names if name.startswith("on") or name == "style"]


def test_the_script_never_parses_markup_or_code() -> None:
    forbidden = (
        r"innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|DOMParser|document\.write|srcdoc|\beval\b"
    )
    assert re.findall(forbidden + r"|\bFunction\(|javascript:|cssText|import\(", SCRIPT) == []


def test_links_from_strangers_have_one_way_in() -> None:
    """Every link the script makes starts with a path of this hub, except those that `webLink` has checked."""
    targets = re.findall(r"href: ([^,}]+)", SCRIPT)
    assert targets.count("url.href") == 1
    assert all(re.match(r"`(#/runs/|/v1/)", target) for target in targets if target != "url.href")
    assert SCRIPT.count('rel: "noopener noreferrer nofollow"') == 1


def test_nothing_comes_from_elsewhere() -> None:
    for name, source in SOURCES.items():
        without_namespace = source.replace("http://www.w3.org/2000/svg", "")  # a name, not an address
        assert re.findall(r"https?://|[\"'(]//|url\(|@import", without_namespace) == [], name
    for target in [*PAGE.all("src"), *PAGE.all("href")]:
        assert target.startswith(("/static/", "/v1/", "#")), target


# --- page, script and hub agree -------------------------------------------------------------------------------------------


def test_every_path_the_page_uses_exists(hub: tuple[Hub, str]) -> None:
    routes = create_app(hub[0]).routes

    def is_known(path: str) -> bool:
        scope = {"type": "http", "method": "GET", "path": path}
        return any(route.matches(scope)[0] is Match.FULL for route in routes)

    in_script = {re.sub(r"\$\{[^}]*\}", "1", path) for path in re.findall(r"[\"`](/[a-z][^\"`]*)[\"`]", SCRIPT)}
    assert {"/healthz", "/v1/hub", "/v1/runs/1/nodes/1", "/v1/blobs/1", "/v1/log/checkpoint"} <= in_script
    in_page = {target for target in [*PAGE.all("src"), *PAGE.all("href")] if target.startswith("/")}
    assert [path for path in sorted(in_script | in_page) if not is_known(path)] == []
    assert SCRIPT.count("fetch(") == 1, "all questions go through one function"
    assert not is_known("/v1/no-such-thing"), "this test can fail"


def test_every_element_the_script_looks_for_exists() -> None:
    ids = PAGE.all("id")
    assert len(ids) == len(set(ids))
    assert set(re.findall(r"\$\(\"([^\"]+)\"\)", SCRIPT)) <= set(ids)
    in_page = {*PAGE.all("data-copy"), *(name for value in PAGE.all("aria-labelledby") for name in value.split())}
    assert in_page <= set(ids)


def keys(name: str) -> set[str]:
    """The keys of an object literal in the script."""
    found = re.search(rf"^const {name} = \{{(.*?)\}};$", SCRIPT, re.MULTILINE | re.DOTALL)
    assert found is not None
    return set(re.findall(r"(?:^\s*|, | )([a-z]+): [{\"]", found[1], re.MULTILINE)) - {"name", "label"}


def test_the_script_knows_every_state_there_is(hub: tuple[Hub, str]) -> None:
    letters = set(re.findall(r"(?:THEN|ELSE) '(\w)'", queries._PROGRESS))
    assert keys("STATES") == letters
    assert keys("RUN_LETTERS") == set(queries.stats(hub[0])["runs"])
    assert keys("AILMENTS") | {"operator"} == set(Service(hub[0]).health()["checks"]), (
        "that one has a notice of its own"
    )


def test_the_commands_on_the_page_work() -> None:
    commands = re.findall(r"command\(`([^`]+)`\)", SCRIPT)
    assert {command.split()[1] for command in commands} == {"work", "export", "verify", "results"}
    for command in commands:
        filled = command.replace("${location.origin}", "https://hub.example.org").replace("${run.id}", "primes-1")
        assert build_parser().parse_args(shlex.split(filled)[1:]).command is not None, command


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
def test_the_script_is_valid_javascript(tmp_path: Path) -> None:
    module = tmp_path / "app.mjs"
    module.write_text(SCRIPT, encoding="utf-8")
    checked = subprocess.run(["node", "--check", module], capture_output=True, text=True, check=False)
    assert checked.returncode == 0, checked.stderr


# --- what the page gets to know about tasks -------------------------------------------------------------------------------


def progress(world: World, run: str) -> str:
    """The letters for all tasks, which must be the same in both places that report them."""
    letters: str = queries.run(world.hub, run)["progress"]
    assert "".join(node["progress"] for node in queries.nodes(world.hub, run, 0)["nodes"]) == letters
    return letters


def test_progress_has_a_letter_for_every_task(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0)
    graph = Graph("g")
    kernel = graph.kernel("k", b"kernel")
    bad = graph.task("bad", kernel, args=["fail"])
    good = graph.task("good", kernel)
    graph.task("after-bad", kernel, files={"in/x": bad.stdout})
    graph.task("after-good", kernel, files={"in/x": good.stdout})
    run = world.submit(graph)
    assert progress(world, run) == "wwww"

    alice, bob = world.join("alice", approved=True), world.join("bob", approved=True)
    grants = {grant.unit.args[:1] == ["fail"]: grant for grant in world.lease(alice, 2)}
    assert progress(world, run) == "ppww", "somebody is working on them"
    world.answer(alice, grants[True])
    world.answer(alice, grants[False])
    assert world.one("SELECT count(*) FROM leases WHERE state = 'active'") == 0
    assert progress(world, run) == "ppww", "they do not fall back to waiting between two volunteers"
    for grant in world.lease(bob, 2):
        world.answer(bob, grant)
    assert progress(world, run) == "cdww", "a claimed failure goes to the referee"
    world.referee()
    assert progress(world, run) == "fdsw"
    world.hub.cancel(run)
    assert progress(world, run) == "fdsx"


def test_votes_are_counted_while_the_hub_checks_them(tmp_path: Path) -> None:
    world = World(tmp_path, audit_rate=0)
    run = world.submit(simple_graph())

    def seen() -> tuple[int, str]:
        (node,) = queries.nodes(world.hub, run, 0)["nodes"]
        return node["votes"], node["progress"]

    assert seen() == (0, "w")
    world.work(world.join("a"))
    assert seen() == (1, "p")
    world.work(world.join("b"))
    assert seen() == (2, "c")
    world.referee()
    assert seen() == (2, "d")


def test_the_policy_of_a_task_is_known_before_it_starts(tmp_path: Path) -> None:
    def truth(unit: Unit) -> tuple[Outcome, list[bytes]]:
        return outcome_with(output_of(unit), name="out/claim")

    world = World(tmp_path, audit_rate=0, truth=truth)
    graph = Graph("g")
    kernel, checker = graph.kernel("k", b"kernel"), graph.kernel("c", b"checker")
    first = graph.task("first", kernel, verify=quorum(3))
    graph.task("second", kernel, files={"in/x": first.stdout}, verify=certificate(checker, outputs=["out/claim"]))
    nodes = queries.nodes(world.hub, world.submit(graph), 0)["nodes"]
    assert [(node["state"], node["verification"], node["quorum"]) for node in nodes] == [
        ("scheduled", "quorum", 3),
        ("waiting", "certificate", None),
    ]


def test_results_that_were_known_before_a_computation_was_submitted(tmp_path: Path) -> None:
    """The page said of every computation that it was in the log before any of its results. That is the point of the log."""
    world = World(tmp_path, audit_rate=0)
    first = world.submit(simple_graph(2))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    second = world.submit(simple_graph(3, name="larger"))
    for who in list(world.people.values()):
        world.work(who)
    assert world.run_state(second) == "succeeded"
    assert [queries.run(world.hub, run)["known_before"] for run in (first, second)] == [0, 2]
