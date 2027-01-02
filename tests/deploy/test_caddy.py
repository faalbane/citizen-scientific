"""``deploy/Caddyfile`` with a real Caddy in front of a real hub."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

from csci.blobs import BlobStore
from csci.canonical import digest_bytes
from csci.client import HubClient, KnownHubs
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.protocol import RegisterRequest
from tests.net.support import Volunteer, eventually
from tests.net.test_service import submit

CADDY = shutil.which("caddy")
CADDYFILE = Path(__file__).parents[2] / "deploy" / "Caddyfile"
EPOCH = "Thu, 01 Jan 1970 00:00:00 GMT"
KERNEL = b"\0asm" + b"a kernel of some size" * 50_000

pytestmark = pytest.mark.skipif(CADDY is None, reason="needs caddy, from https://caddyserver.com")


@dataclass
class Deployment:
    hub: Hub
    direct: str  # where the hub itself listens
    public: str  # where everybody else goes


def unused_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return int(listener.getsockname()[1])


@pytest.fixture
def deployed(tmp_path: Path) -> Iterator[Deployment]:
    Hub.create(tmp_path / "hub", "Test hub")
    config = HubConfig(
        min_free_bytes=0, idle_audits=False, audit_rate=0, trusted_proxies=("127.0.0.1",), proxy_sends_files=True
    )
    (tmp_path / "files").mkdir()
    (tmp_path / "files" / "csci-files").symlink_to(tmp_path / "hub" / "blobs")
    port = unused_port()
    with background_hub(tmp_path / "hub", config) as (hub, url):
        environment = {
            **os.environ,
            "HOME": str(tmp_path),
            "DOMAIN": f"http://127.0.0.1:{port}",
            "HUB": url.removeprefix("http://"),
            "FILES": str(tmp_path / "files"),
        }
        assert CADDY is not None
        validated = subprocess.run(
            [CADDY, "validate", "--config", str(CADDYFILE), "--adapter", "caddyfile"],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        assert validated.returncode == 0, validated.stderr
        # Its own port for settings is the same for every Caddy, so two could not run at once.
        settings = subprocess.run(
            [CADDY, "adapt", "--config", str(CADDYFILE)], env=environment, capture_output=True, check=True
        ).stdout
        (tmp_path / "caddy.json").write_bytes(b'{"admin": {"disabled": true},' + settings.lstrip()[1:])
        caddy = subprocess.Popen(
            [CADDY, "run", "--config", str(tmp_path / "caddy.json")], env=environment, stderr=subprocess.DEVNULL
        )
        try:
            public = f"http://127.0.0.1:{port}"
            eventually(lambda: _answers(public), "Caddy to start")
            yield Deployment(hub, url, public)
        finally:
            caddy.terminate()
            caddy.wait(30)


def _answers(url: str) -> bool:
    try:
        return httpx.get(f"{url}/healthz").status_code == 200
    except httpx.HTTPError:
        return False


def publish(hub: Hub, data: bytes) -> str:
    digest = hub.blobs.put(data)
    with hub.db.write() as tx:
        hub._publish_blob(tx, digest)
    return f"/v1/blobs/{digest}"


def interesting(answer: httpx.Response) -> dict[str, str]:
    boring = ("date", "server", "via", "vary")  # Caddy adds the last one to every file
    return {name: value for name, value in answer.headers.items() if name not in boring}


def test_caddy_sends_what_the_hub_would_have_sent(deployed: Deployment) -> None:
    path = publish(deployed.hub, KERNEL)
    told = httpx.get(deployed.direct + path)
    assert (told.status_code, told.content) == (200, b""), "the hub only says where it is"
    assert told.headers["x-accel-redirect"].startswith("/csci-files/")

    sent = httpx.get(deployed.public + path)
    assert (sent.status_code, sent.content) == (200, KERNEL)
    assert "x-accel-redirect" not in sent.headers, "where files are is nobody's business"
    deployed.hub.config = deployed.hub.config.model_copy(update={"proxy_sends_files": False})
    by_itself = httpx.get(deployed.direct + path)
    assert by_itself.content == KERNEL
    assert interesting(sent) == interesting(by_itself)


def test_parts_and_repetitions(deployed: Deployment) -> None:
    url = deployed.public + publish(deployed.hub, KERNEL)
    part = httpx.get(url, headers={"Range": "bytes=10-19"})
    assert (part.status_code, part.content) == (206, KERNEL[10:20])
    head = httpx.head(url)
    assert (head.status_code, head.headers["content-length"]) == (200, str(len(KERNEL)))
    known = httpx.get(url, headers={"If-None-Match": head.headers["etag"]})
    assert (known.status_code, known.content) == (304, b"")


def test_undecided_results_stay_secret(deployed: Deployment) -> None:
    """Caddy could read them all. It asks the hub about every single one, and nobody can ask Caddy for a file directly."""
    undecided = deployed.hub.blobs.put(b"a result that is waiting for a second opinion")
    unknown = digest_bytes(b"nobody has ever had this")
    answers = [httpx.get(f"{deployed.public}/v1/blobs/{digest}") for digest in (undecided, unknown)]
    assert [answer.status_code for answer in answers] == [404, 404]
    assert answers[0].content == answers[1].content
    assert interesting(answers[0]) == interesting(answers[1])
    where = deployed.hub.blobs.path(undecided).relative_to(deployed.hub.blobs.root).as_posix()
    for path in (f"/csci-files/{where}", f"/{where}", "/csci-files/", "/csci-files/..%2f..%2fhub%2fhub.pem"):
        for headers in ({}, {"X-Accel-Redirect": f"/csci-files/{where}"}):
            assert httpx.get(deployed.public + path, headers=headers).status_code == 404, path


def test_nobody_learns_when_a_file_was_uploaded_again(deployed: Deployment) -> None:
    """Whoever could see it would know what somebody has just returned for a task that is not decided."""
    url = deployed.public + publish(deployed.hub, KERNEL)
    file = deployed.hub.blobs.path(digest_bytes(KERNEL))
    questions: list[dict[str, str]] = [
        {},
        {"If-Modified-Since": "Wed, 01 Jan 2020 00:00:00 GMT"},
        {"If-Unmodified-Since": "Wed, 01 Jan 2020 00:00:00 GMT"},
        {"Range": "bytes=0-9", "If-Range": "Fri, 14 Jul 2017 02:40:00 GMT"},  # the exact second of the first upload
    ]
    seen = []
    for uploaded_at in (1_500_000_000, 1_750_000_000):
        os.utime(file, (uploaded_at, uploaded_at))
        answers = [httpx.get(url, headers=question) for question in questions]
        assert all(answer.headers["last-modified"] == EPOCH for answer in answers)
        seen.append([(answer.status_code, interesting(answer), answer.content) for answer in answers])
    assert seen[0] == seen[1]


@pytest.mark.usefixtures("hurry")
def test_a_computation_from_behind_caddy(deployed: Deployment, tmp_path: Path) -> None:
    hub, me = deployed.hub, Identity.generate()
    run = submit(hub, 3)
    client = HubClient(deployed.public, KnownHubs(tmp_path / "known.json"), me)
    client.info()
    client.post("/v1/workers", RegisterRequest(name="tester", platform="other"))
    hub.approve(me.id)
    assert Volunteer(client, me, tmp_path).start().finish(60).finished == 3
    with hub.db.read() as tx:
        assert tx.execute("SELECT state FROM runs WHERE id = ?", (run,)).fetchone()[0] == "succeeded"
        outcome = tx.execute("SELECT outcome FROM jobs").fetchone()[0]
        digest = tx.execute("SELECT json_extract(?, '$.outputs.stdout')", (outcome,)).fetchone()[0]
    client.download(digest, BlobStore(tmp_path / "copy"), 10**6)


def test_callers_cannot_say_where_they_are(deployed: Deployment, tmp_path: Path) -> None:
    """The hub believes Caddy, and Caddy believes nobody."""
    me = Identity.generate()
    http = httpx.Client(headers={"X-Forwarded-For": "198.51.100.7"})
    client = HubClient(deployed.public, KnownHubs(tmp_path / "known.json"), me, http=http)
    client.info()
    client.post("/v1/workers", RegisterRequest(name="tester", platform="other"))
    with deployed.hub.db.read() as tx:
        network = tx.execute("SELECT network FROM workers").fetchone()[0]
    assert network == deployed.hub.network_of("127.0.0.1")
