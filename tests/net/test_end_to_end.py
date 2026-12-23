"""Real processes: a hub, harnesses and their sandboxes. Slow by the standards of this directory, so there is little of it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from csci import Graph, quorum
from csci.client import HubClient, KnownHubs
from csci.evidence import Submission
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.protocol import SubmitRequest
from csci.runtime import sandbox
from csci.worker.agent import MIB, Agent, Event, Options
from tests.conftest import HELLO, SPIN
from tests.net.support import at_work, eventually

pytestmark = pytest.mark.slow
CONFIG = HubConfig(min_free_bytes=0, idle_audits=False, audit_rate=0)
linux = pytest.mark.skipif(sys.platform != "linux", reason="looks into /proc")


class Lab:
    """A directory with a hub and a scientist, and volunteers who come and go."""

    def __init__(self, home: Path) -> None:
        self.home, self.root = home, home / "hub"
        self.scientist = Identity.generate()
        Hub.create(self.root, "Test hub")
        self.port = 0

    @contextmanager
    def open(self) -> Iterator[tuple[Hub, str]]:
        """Start the hub, or start it again at the same address."""
        with background_hub(self.root, CONFIG, port=self.port) as (hub, url):
            self.port = urlsplit(url).port or 0
            hub.authorize(self.scientist.id, "tests")
            yield hub, url

    def submit(self, url: str, graph: Graph) -> str:
        client = HubClient(url, KnownHubs(self.home / "known.json"), self.scientist)
        for data in graph.blobs.values():
            client.upload("/v1/blobs", data)
        submission = Submission(hub=client.hub, manifest=graph.manifest().digest)
        signature = self.scientist.sign_object("submission", submission.to_wire())
        return str(client.post("/v1/runs", SubmitRequest(manifest=graph.manifest(), signature=signature))["run"])

    def volunteer(self, url: str, name: str, **options: object) -> tuple[Agent, list[Event], threading.Thread]:
        home, me, events = self.home / name, Identity.generate(), list[Event]()
        home.mkdir()
        me.save(home / "identity.pem")
        settings = Options(name=name, memory_bytes=2048 * MIB, **options)  # type: ignore[arg-type]
        client = HubClient(url, KnownHubs(home / "known.json"), me)
        agent = Agent(client, me, settings, cache=home / "cache", state=home / "state", on_event=events.append)
        at_work.append(agent)
        return agent, events, threading.Thread(target=agent.run, name=name)


def state_of(hub: Hub, run: str) -> str:
    with hub.db.read() as tx:
        return str(tx.execute("SELECT state FROM runs WHERE id = ?", (run,)).fetchone()[0])


def children() -> set[int]:
    """Processes started by this one that are still running."""
    found = set()
    for file in Path("/proc/self/task").glob("*/children"):
        try:
            found |= {int(pid) for pid in file.read_text().split()}
        except OSError:  # the thread has just ended
            continue
    return {pid for pid in found if Path(f"/proc/{pid}/cmdline").exists() and Path(f"/proc/{pid}/cmdline").read_bytes()}


@pytest.mark.usefixtures("hurry")
def test_a_computation_outlives_a_restart(tmp_path: Path) -> None:
    """Two real harnesses, and a hub that is restarted under them. Everything is computed, compared and accepted."""
    lab, graph = Lab(tmp_path), Graph("hello")
    kernel = graph.kernel("hello", HELLO)
    parts = [graph.task(f"part-{number}", kernel, args=[number]) for number in range(3)]
    graph.task("all", kernel, files={f"in/{part.id}": part.stdout for part in parts})
    crowd = []
    with lab.open() as (hub, url):
        run = lab.submit(url, graph)
        crowd = [lab.volunteer(url, name) for name in ("alice", "bob")]
        for _, _, thread in crowd:
            thread.start()
        eventually(lambda: sum(agent.finished for agent, _, _ in crowd) >= 2, "a part of the work", 60)
        assert state_of(hub, run) == "running"
    with lab.open() as (hub, _):
        eventually(lambda: state_of(hub, run) != "running", "the rest of the work", 60)
        for agent, _, _ in crowd:
            agent.drain()
        for _, _, thread in crowd:
            thread.join(30)
            assert not thread.is_alive()
        assert state_of(hub, run) == "succeeded"
        with hub.db.read() as tx:
            assert tx.execute("SELECT count(*) FROM votes WHERE verdict != 'accepted'").fetchone()[0] == 0
            assert tx.execute("SELECT count(*) FROM workers WHERE errors > 0 OR rejected > 0").fetchone()[0] == 0


SPY = """
import json, os, sys
report, *rest = sys.argv[1:]
files = {fd: os.readlink(f"/proc/self/fd/{fd}") for fd in os.listdir("/proc/self/fd") if os.path.exists(f"/proc/self/fd/{fd}")}
with open(report, "w") as handle:
    json.dump({"environment": dict(os.environ), "arguments": rest, "files": files, "directory": os.getcwd()}, handle)
sys.argv = [sys.argv[0], *rest]
"""


@linux
def test_what_a_sandbox_process_gets_to_see(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If a task ever breaks out, there must be nothing worth having in the process it finds itself in."""
    report, requests = tmp_path / "report.json", list[bytes]()
    real_command, real_write = sandbox._command, sandbox.write_frame
    monkeypatch.setattr(
        sandbox,
        "_command",
        lambda: [*(command := real_command())[:3], SPY + command[3], str(report), *command[4:]],
    )

    def write(stream: object, header: dict[str, object], blobs: list[bytes]) -> None:
        requests.append(json.dumps(header).encode() + b"".join(blobs))
        real_write(stream, header, blobs)  # type: ignore[arg-type]

    monkeypatch.setattr(sandbox, "write_frame", write)
    secrets = {
        "AWS_SECRET_ACCESS_KEY": "hunter2-aws",
        "HTTPS_PROXY": "http://user:hunter2-proxy@proxy",
        "HOME": "/hunter2",
    }
    secrets |= {"CSCI_HOME": str(tmp_path / "hunter2-home"), "LD_PRELOAD": "", "PYTHONPATH": "/hunter2-path"}
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    lab, graph = Lab(tmp_path), Graph("hello")
    graph.task("t", graph.kernel("hello", HELLO), verify=quorum(1))
    with lab.open() as (_, url):
        lab.submit(url, graph)
        agent, _, thread = lab.volunteer(url, "alice", max_tasks=1)
        thread.start()
        thread.join(60)
        assert agent.finished == 1
    seen = json.loads(report.read_text())
    assert set(seen["environment"]) <= {"PATH", "LD_LIBRARY_PATH", "TEMP", "TMP", "LC_CTYPE"}
    assert set(seen["files"]) - {"0", "1", "2"} == set(), "no sockets, no databases, no keys"
    assert all(target.startswith("pipe:") for target in seen["files"].values())
    key = (tmp_path / "alice" / "identity.pem").read_text().splitlines()[1]
    everything = report.read_bytes() + b"".join(requests)
    assert requests
    for secret in (b"hunter2", key.encode(), agent._identity._key.private_bytes_raw()):
        assert secret not in everything


@linux
def test_abandoning_leaves_no_process_behind(tmp_path: Path) -> None:
    lab, graph = Lab(tmp_path), Graph("spin")
    graph.task("t", graph.kernel("spin", SPIN))
    before = children()
    with lab.open() as (hub, url):
        lab.submit(url, graph)
        agent, events, thread = lab.volunteer(url, "alice")
        thread.start()
        eventually(lambda: children() - before, "the sandbox to start", 60)
        time.sleep(0.5)  # until the kernel really runs
        started = time.monotonic()
        agent.abandon()
        thread.join(30)
        assert not thread.is_alive()
        assert time.monotonic() - started < 10
        assert children() - before == set()
        assert [event.kind for event in events] == ["started", "failed"]
        with hub.db.read() as tx:
            assert tx.execute("SELECT state FROM leases").fetchall() == [], "given back"


HARNESS = """
import sys
from pathlib import Path
from csci.client import HubClient, KnownHubs
from csci.identity import Identity
from csci.worker.agent import Agent, Options
url, home = sys.argv[1], Path(sys.argv[2])
me = Identity.generate()
agent = Agent(HubClient(url, KnownHubs(home / "known.json"), me), me, Options(name="alice"), cache=home, state=home)
agent.run()
"""


@linux
def test_killing_a_harness_ends_its_sandboxes(tmp_path: Path) -> None:
    """However it dies. An orphan would keep one of the volunteer's cores busy for hours, with nobody to stop it."""
    lab, graph = Lab(tmp_path), Graph("spin")
    graph.task("t", graph.kernel("spin", SPIN))
    with lab.open() as (_, url):
        lab.submit(url, graph)
        home = tmp_path / "alice"
        home.mkdir()
        importable = os.pathsep.join(entry for entry in sys.path if entry)
        harness = subprocess.Popen(
            [sys.executable, "-c", HARNESS, url, str(home)], env={**os.environ, "PYTHONPATH": importable}
        )

        def sandboxes() -> set[str]:
            files = Path(f"/proc/{harness.pid}/task").glob("*/children")
            return {pid for file in files for pid in file.read_text().split()}

        try:
            eventually(sandboxes, "the sandbox to start", 60)
            time.sleep(0.5)
            orphans = sandboxes()
        finally:
            harness.kill()
            harness.wait()
        eventually(lambda: not any(_alive(pid) for pid in orphans), "the sandbox to end", 10)


def _alive(pid: str) -> bool:
    try:
        return bool(Path(f"/proc/{pid}/cmdline").read_bytes())
    except OSError:
        return False
