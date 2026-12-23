"""The command line, run the way people run it: arguments in, text and an exit status out."""

from __future__ import annotations

import io
import json
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
import uvicorn

from csci.cli import main
from csci.hub.app import create_app
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.protocol import RegisterRequest
from tests.conftest import HELLO, wat
from tests.hub.world import World

QUIET = wat('(module (memory (export "memory") 1) (func (export "_start")))')
CRASH = wat('(module (memory (export "memory") 1) (func (export "_start") unreachable))')

GRAPH = """
from pathlib import Path

from csci import Graph, certificate, quorum

HERE = Path(__file__).parent


def graph(parts: int = 2) -> Graph:
    g = Graph("greeting", title="Saying ok, twice over")
    hello, quiet = g.kernel("hello", HERE / "hello.wasm"), g.kernel("quiet", HERE / "quiet.wasm")
    tasks = [g.task(f"part-{n}", hello, args=[n], verify=quorum(1)) for n in range(parts)]
    g.task("total", hello, files={f"in/{t.id}": t.stdout for t in tasks}, verify=quorum(1))
    g.task("claim", hello, args=["claim"], verify=certificate(quiet, outputs=["stdout"]))
    return g
"""


@dataclass(frozen=True)
class Result:
    status: int
    out: str
    err: str

    @property
    def json(self) -> dict[str, object]:
        return json.loads(self.out)


Cli = Callable[..., Result]


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test has a key, known hubs and caches of its own."""
    monkeypatch.setenv("CSCI_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CSCI_CACHE_DIR", str(tmp_path / "cache"))
    for name in ("CSCI_HUB", "NO_COLOR"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path / "home"


@pytest.fixture
def cli(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> Cli:
    """Run a command in this process, with ``answer`` as what the user types."""

    def run(*arguments: object, answer: str = "") -> Result:
        capsys.readouterr()
        monkeypatch.setattr(sys, "stdin", io.StringIO(answer))
        status = main([str(argument) for argument in arguments])
        out, err = capsys.readouterr()
        assert "\x1b" not in out + err, "no colour without a terminal"
        assert "\r" not in out + err, "no carriage returns without a terminal"
        assert "Traceback" not in err
        return Result(status, out, err)

    return run


def _heed_signals() -> None:
    """A test suite that runs in the background, or under nohup, ignores some, and so would everything it starts."""
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.SIG_DFL)


@contextmanager
def process(*arguments: object, **options: object) -> Iterator[subprocess.Popen[str]]:
    """Run a command as a process of its own, with both of its outputs in one pipe. It never outlives the test."""
    command = [sys.executable, "-m", "csci", *map(str, arguments)]
    if sys.platform != "win32":
        options.setdefault("preexec_fn", _heed_signals)
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)  # type: ignore[call-overload]
    try:
        yield child
    finally:
        child.kill()
        child.communicate()


def read_until(child: subprocess.Popen[str], text: str) -> str:
    """Everything the process prints up to and including the line that contains ``text``."""
    assert child.stdout is not None
    lines: list[str] = []
    while not lines or text not in lines[-1]:
        line = child.stdout.readline()
        assert line, f"ended before saying {text!r}: {''.join(lines)}"
        lines.append(line)
    return "".join(lines)


# Tests that are not about isolation work on every system, also where WebAssembly is the only barrier.
ANYWHERE = "--wasm-only"


def write_graph(directory: Path, source: str = GRAPH) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for name, wasm in {"hello": HELLO, "quiet": QUIET, "crash": CRASH}.items():
        (directory / f"{name}.wasm").write_bytes(wasm)
    path = directory / "graph.py"
    path.write_text(source, encoding="utf-8")
    return path


@pytest.fixture
def graph(tmp_path: Path) -> Path:
    return write_graph(tmp_path / "graph")


# --- hubs -----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RealHub:
    """A hub that is really running, and a computation that volunteers have really finished on it."""

    url: str
    hub: Hub
    scientist: Path  # home directory of somebody who may submit
    volunteer: Path  # home directory of an approved volunteer
    run: str


@pytest.fixture(scope="package")
def finished(tmp_path_factory: pytest.TempPathFactory) -> Iterator[RealHub]:
    """Submit, compute and settle one small graph, only through commands."""
    root = tmp_path_factory.mktemp("finished")
    Hub.create(root / "hub", "Test hub")
    config = HubConfig(name="Test hub", min_free_bytes=0, idle_audits=False, audit_rate=0)
    with background_hub(root / "hub", config) as (hub, url), pytest.MonkeyPatch.context() as patch:
        patch.setenv("CSCI_HUB", url)
        patch.setenv("CSCI_CACHE_DIR", str(root / "cache"))
        for name in ("scientist", "volunteer"):
            identity = Identity.generate()
            identity.save(root / name / "identity.pem")
            if name == "scientist":
                hub.authorize(identity.id, name)
            else:
                hub.register(identity.id, RegisterRequest(name="somebody", platform="other"))
                hub.approve(identity.id)
        patch.setenv("CSCI_HOME", str(root / "scientist"))
        assert main(["submit", str(write_graph(root / "graph")), "--yes"]) == 0
        patch.setenv("CSCI_HOME", str(root / "volunteer"))
        assert main(["work", "--until-idle", "--cores", "2", "--name", "Ada [x](y)", ANYWHERE]) == 0
        patch.undo()
        yield RealHub(url, hub, root / "scientist", root / "volunteer", "greeting-1")


@contextmanager
def serving(hub: Hub) -> Iterator[str]:
    """Serve a hub in whatever state it is, without a referee or a clock that would change it."""
    config = uvicorn.Config(create_app(hub), host="127.0.0.1", port=0, log_level="critical", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


@pytest.fixture
def world(tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    """A hub with simulated volunteers, served over HTTP. The user of the command line is its scientist."""
    simulated = World(tmp_path / "world", audit_rate=0)
    simulated.scientist.save(home / "identity.pem")
    with serving(simulated.hub) as url:
        monkeypatch.setenv("CSCI_HUB", url)
        yield simulated
    simulated.hub.close()
