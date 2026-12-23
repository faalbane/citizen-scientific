"""A hub as a whole: what it says about its health, and what becomes of everybody's work when it goes away for a while."""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import threading
import time
from collections import namedtuple
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

from csci import quorum
from csci.blobs import ABANDONED_SECONDS, BlobStore
from csci.canonical import digest_bytes
from csci.client import HubClient, KnownHubs
from csci.evidence import Submission
from csci.hub import server, state
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.referee import Referee
from csci.hub.server import Service, background_hub
from csci.identity import Identity
from csci.protocol import RegisterRequest
from csci.runtime.sandbox import SandboxResult
from csci.transport import body_hash, new_nonce, sign_request
from csci.worker.agent import _Task
from tests.hub.world import World, simple_graph
from tests.net.support import Volunteer, Wire, eventually, honest

CONFIG = HubConfig(min_free_bytes=0, idle_audits=False, audit_rate=0)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    Hub.create(tmp_path / "hub", "Test hub")
    return tmp_path / "hub"


@pytest.fixture
def service(world: World) -> Iterator[Service]:
    service = Service(world.hub, tick_seconds=0.01)
    service.start()
    yield service
    service.stop()


# --- health ---------------------------------------------------------------------------------------------


def checks(service: Service) -> dict[str, bool]:
    report = service.health()
    assert report["ok"] == all(report["checks"].values())
    return dict(report["checks"])


def test_a_healthy_hub(service: Service) -> None:
    assert checks(service) == {"housekeeping": True, "referee": True, "disk": True, "operator": True}


def test_a_thread_that_died(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Referee, "_loop", lambda _, lane: None if lane == "execute" else time.sleep(5))
    service = Service(world.hub)
    service.referee.start()
    eventually(lambda: not checks(service)["referee"])


def test_housekeeping_that_fails_all_the_time(
    service: Service, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Once is a hiccup. If it lasts, leases do not expire any more and somebody has to have a look."""
    monkeypatch.setattr(server, "STALE_SECONDS", 0.3)
    tick = service.hub.tick
    monkeypatch.setattr(service.hub, "tick", lambda: 1 / 0)
    eventually(lambda: not checks(service)["housekeeping"])
    assert "housekeeping failed" in caplog.text
    monkeypatch.setattr(service.hub, "tick", tick)
    eventually(lambda: checks(service)["housekeeping"], "it to recover by itself")


def test_a_disk_that_is_nearly_full(service: Service, monkeypatch: pytest.MonkeyPatch) -> None:
    """The hub stops handing out work while there is still room to finish what is under way."""
    usage, free = namedtuple("Usage", "free"), [999]
    monkeypatch.setattr(service.hub, "config", service.hub.config.model_copy(update={"min_free_bytes": 1000}))
    monkeypatch.setattr(state.shutil, "disk_usage", lambda _: usage(free[0]))
    assert not checks(service)["disk"]
    free[0] = 1000
    assert checks(service)["disk"]


def test_what_a_monitoring_system_sees(world: World) -> None:
    report = {"ok": True, "checks": {"disk": True}, "waiting_for_referee": 0}
    wire = Wire(world, lambda: report)
    assert (wire.ask("GET", "/healthz").status, wire.ask("GET", "/healthz").json) == (200, report)
    report["ok"] = False
    assert (wire.ask("GET", "/healthz").status, wire.ask("GET", "/healthz").json) == (503, report)
    wire.close()


def test_a_health_check_that_fails_itself(world: World) -> None:
    wire = Wire(world, lambda: {}["missing"])
    answer = wire.ask("GET", "/healthz")
    assert (answer.status, answer.json) == (500, {"error": "internal error"})
    wire.close()


# --- going away and coming back -------------------------------------------------------------------------


def submit(hub: Hub, tasks: int = 1) -> str:
    """A computation for which one approved volunteer is enough."""
    scientist = Identity.from_seed(b"s" * 32)
    hub.authorize(scientist.id, "tests")
    graph = simple_graph(tasks, verify=quorum(1))
    for data in graph.blobs.values():
        hub.supplied(scientist.id, hub.blobs.put(data))
    manifest = graph.manifest()
    submission = Submission(hub=hub.id, manifest=manifest.digest)
    return hub.submit(scientist.id, manifest, scientist.sign_object("submission", submission.to_wire()))


def count(hub: Hub, query: str) -> int:
    with hub.db.read() as tx:
        return int(tx.execute(f"SELECT count(*) FROM {query}").fetchone()[0])


@pytest.mark.usefixtures("hurry")
def test_a_restart_in_the_middle_costs_nobody_anything(root: Path, tmp_path: Path) -> None:
    """Over real sockets: a hub that is updated while a volunteer computes for hours and finishes in the meantime."""
    done, me = threading.Event(), Identity.generate()

    def compute(task: _Task) -> SandboxResult:
        done.wait(20)
        return honest(task.grant.unit)

    with background_hub(root, CONFIG) as (hub, url):
        run, port = submit(hub), urlsplit(url).port
        client = HubClient(url, KnownHubs(tmp_path / "known.json"), me)
        harness = Volunteer(client, me, tmp_path, compute, until_idle=False)
        client.info()
        client.post("/v1/workers", RegisterRequest(name="tester", platform="other"))
        hub.approve(me.id)
        harness.start()
        eventually(lambda: "started" in harness.kinds())
    done.set()
    eventually(lambda: "offline" in harness.kinds(), "the harness to miss the hub")
    assert harness.finished == 0
    assert port is not None
    with background_hub(root, CONFIG, port=port) as (hub, _):
        eventually(lambda: harness.finished == 1, "the result to arrive after all")
        harness.drain()
        harness.finish()
        assert count(hub, f"runs WHERE id = '{run}' AND state = 'succeeded'") == 1
        assert (count(hub, "votes"), count(hub, "leases")) == (1, 1), "the same lease, and counted once"
        assert count(hub, "votes WHERE lapsed") == 0, "the time without a hub is not held against anybody"
    assert harness.kinds() == ["started", "offline", "online", "counted"]


def test_stopping_does_not_wait_for_somebody_who_never_finishes(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "GRACE_SECONDS", 1)
    me, data = Identity.generate(), b"x" * 1000
    with background_hub(root, CONFIG) as (hub, url):
        hub.authorize(me.id, "tests")
        path, parts = f"/v1/blobs/{digest_bytes(data)}", urlsplit(url)
        headers = sign_request(me, hub.id, "PUT", path, body_hash(data), int(time.time()), new_nonce())
        lines = [f"PUT {path} HTTP/1.1", "Host: x", "Content-Length: 1000", *(f"{k}: {v}" for k, v in headers.items())]
        connection = socket.create_connection((parts.hostname, parts.port))
        connection.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + data[:100])
        incoming = root / "blobs" / "incoming"
        eventually(lambda: any(file.stat().st_size >= 0 for file in incoming.iterdir()), "the upload to begin")
        started = time.monotonic()
    assert time.monotonic() - started < 9, "it would give up on its own server after ten"
    assert list(incoming.iterdir()) == [], "and what had arrived is gone"
    connection.close()


def test_a_hub_that_stops_takes_its_threads_with_it(root: Path) -> None:
    """Tests, demos and notebooks open many hubs in one process."""
    before = set(threading.enumerate())

    def its_threads() -> set[str]:
        started = [thread.name for thread in threading.enumerate() if thread not in before]
        return {name.split("_")[0] for name in started if name.startswith("csci-")}

    with background_hub(root, CONFIG) as (_, url):
        httpx.get(f"{url}/v1/stats")
        httpx.post(f"{url}/v1/leases")
        assert its_threads() >= {"csci-visitor", "csci-request", "csci-housekeeping", "csci-http"}
    eventually(lambda: not its_threads(), "every thread to end")


def test_what_a_killed_hub_leaves_behind_is_swept_up(tmp_path: Path) -> None:
    store = BlobStore(tmp_path)
    kept = store.put(b"complete")
    old, fresh = store.root / "incoming" / "old", store.root / "incoming" / "fresh"
    for file in (old, fresh):
        file.write_bytes(b"half a file")
    long_ago = time.time() - ABANDONED_SECONDS - 60
    os.utime(old, (long_ago, long_ago))
    os.utime(store.path(kept), (long_ago, long_ago))
    BlobStore(tmp_path)
    assert (old.exists(), fresh.exists(), kept in store) == (False, True, True), "another process may still be writing"


def test_files_that_do_not_belong_here_are_ignored(tmp_path: Path) -> None:
    """File managers leave some in every directory they show."""
    store = BlobStore(tmp_path)
    digest = store.put(b"data")
    (store.path(digest).parent / ".DS_Store").write_bytes(b"x")
    (store.root / "Thumbs.db").write_bytes(b"x")
    (store.root / "ab").mkdir(exist_ok=True)
    assert list(store) == [digest]
    assert store.trim(0) == 4096


def test_a_disk_that_fills_up_while_a_file_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Closing the file fails as well, because that writes the rest. Even so, nothing may stay behind and use up space."""
    store = BlobStore(tmp_path)
    real = Path.open

    def full(path: Path, *args: str) -> object:
        handle = real(path, *args)

        class Full:
            def write(self, data: bytes) -> int:
                return handle.write(data)  # type: ignore[no-any-return]

            def flush(self) -> None:
                raise OSError(28, "No space left on device")

            def close(self) -> None:
                handle.close()
                raise OSError(28, "No space left on device")

        return Full()

    monkeypatch.setattr(Path, "open", full)
    with pytest.raises(OSError, match="No space left"):
        store.put(b"some data")
    assert (list(store), list((tmp_path / "incoming").iterdir())) == ([], [])


@pytest.mark.skipif(os.name != "posix", reason="directories cannot be synced on Windows, and need not be")
def test_a_durable_file_has_a_durable_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The database refers to files. After a power cut, a file without its name is lost."""
    import stat

    synced: list[bool] = []
    monkeypatch.setattr("csci.blobs.os.fsync", lambda fd: synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)))
    BlobStore(tmp_path, durable=True).put(b"important")
    assert synced == [False, True, True]
    BlobStore(tmp_path).put(b"replaceable")
    assert len(synced) == 3


def test_the_event_loop_does_not_wait_for_the_disk(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Syncing a large file can take many seconds. Everybody else's heartbeats have to get through meanwhile."""
    me, data, slow = Identity.generate(), b"an input file", threading.Event()
    with background_hub(root, CONFIG) as (hub, url):
        hub.authorize(me.id, "tests")
        client = HubClient(url, KnownHubs(root / "known.json"), me)
        client.info()
        fsync = os.fsync
        syncing = threading.Event()

        def crawl(fd: int) -> None:
            syncing.set()
            slow.wait(20)
            fsync(fd)

        monkeypatch.setattr("csci.blobs.os.fsync", crawl)
        upload = threading.Thread(target=client.upload, args=("/v1/blobs", data))
        upload.start()
        assert syncing.wait(10)
        assert httpx.get(f"{url}/v1/hub", timeout=5).status_code == 200
        slow.set()
        upload.join(10)
        assert digest_bytes(data) in hub.blobs


FEW_FILES = """
import resource, sys
from pathlib import Path
from csci.hub.server import serve
resource.setrlimit(resource.RLIMIT_NOFILE, (100, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
serve(Path(sys.argv[1]), "127.0.0.1", int(sys.argv[2]))
"""


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such limit")
def test_a_hub_for_more_volunteers_than_a_process_may_open_files(root: Path) -> None:
    """The usual limit is 1024. A hub that everybody likes would refuse most of them, and fail to open its own database."""
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(entry for entry in sys.path if entry)}
    hub = subprocess.Popen([sys.executable, "-c", FEW_FILES, str(root), str(port)], env=environment)
    visitors = []
    try:

        def is_up() -> bool:
            with contextlib.suppress(httpx.HTTPError):
                return httpx.get(f"http://127.0.0.1:{port}/healthz").status_code == 200
            return False

        eventually(is_up, "the hub to start", 60)
        visitors = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(150)]
        assert is_up()
    finally:
        for visitor in visitors:
            visitor.close()
        hub.terminate()
        hub.wait(30)
