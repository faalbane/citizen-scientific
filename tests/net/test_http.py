"""What strangers can do to a hub with plain HTTP, over real sockets and through proxies."""

from __future__ import annotations

import contextlib
import json
import re
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest

from csci.canonical import digest_bytes
from csci.client import HubClient, KnownHubs
from csci.hub import app
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.transport import H_HUB_SIGNATURE, H_NONCE, new_nonce
from tests.hub.world import World, simple_graph
from tests.net.support import Wire

REGISTER = b'{"name":"x","platform":"other"}'


# --- a real server --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Hub, str]]:
    root = tmp_path_factory.mktemp("server") / "hub"
    Hub.create(root, "Test hub")
    with background_hub(root, HubConfig(min_free_bytes=0, idle_audits=False)) as (hub, url):
        yield hub, url


def raw(url: str, data: bytes) -> bytes:
    """Send bytes as they are and return everything that comes back within a moment."""
    parts = urlsplit(url)
    with socket.create_connection((parts.hostname, parts.port), timeout=5) as connection:
        connection.sendall(data)
        connection.settimeout(0.3)
        received = b""
        with contextlib.suppress(TimeoutError, ConnectionResetError):
            while chunk := connection.recv(65536):
                received += chunk
        return received


def status_of(answer: bytes) -> int:
    return int(answer.split(b" ", 2)[1])


@pytest.mark.parametrize(
    ("target", "status"),
    [
        ("/v1/hub", 200),
        ("/%76%31/hub", 200),  # the same path in another spelling
        ("/v1/hub/", 404),  # no redirect
        ("//v1/hub", 404),
        ("//evil.example/v1/hub", 404),
        ("/v1//hub", 404),
        ("/v1/./hub", 404),
        ("/v1/x/../hub", 404),
        ("/v1/%2e%2e/%2e%2e/hub.pem", 404),
        ("/static/..%2f..%2fapp.py", 404),
        ("/static/%2e%2e", 404),
        ("/static/hub.pem", 404),
        ("/v1/blobs/..%2f..%2fhub.pem", 404),
        ("/v1/blobs/%2e%2e", 400),
        ("/v1/blobs/sha256%3A" + "0" * 64, 404),
        ("/v1/runs/%00", 404),
        ("/v1/runs/%ff%fe", 404),
        ("/v1/runs/%F0%9F%92%A9", 404),
        ("/v1/runs/' OR 1=1 --".replace(" ", "%20"), 404),
        ("/v1/log/entries/-1", 400),
        ("/v1/log/entries/" + "9" * 400, 400),
        ("/v1/log/entries/%D9%A3", 400),  # a digit, but not one of ours
        ("/v1/log/leaves/0", 200),
        ("/v1/log/leaves/999999999999999", 400),
        ("/v1/log/retracted/999999999999999", 400),
        ("/v1/log/consistency/1/999999999999999", 400),
        ("/v1/hub?x=1#y", 200),
        ("/" + "a" * 50_000, 404),
        ("*", 404),
        ("http://evil.example/v1/hub", 404),
    ],
)
def test_odd_paths(server: tuple[Hub, str], target: str, status: int) -> None:
    hub, url = server
    answer = raw(url, f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    assert status_of(answer) == status, answer[:300]
    for secret in (b"PRIVATE", b"Traceback", str(hub.root).encode(), b"evil.example"):
        assert secret not in answer
    assert b"location:" not in answer.lower()


@pytest.mark.parametrize("method", ["DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get", "X" * 1000])
def test_odd_methods(server: tuple[Hub, str], method: str) -> None:
    answer = raw(
        server[1], f"{method} /v1/hub HTTP/1.1\r\nHost: x\r\nCookie: secret\r\nConnection: close\r\n\r\n".encode()
    )
    assert status_of(answer) == 405
    (allowed,) = re.findall(rb"(?im)^allow: (.*?)\r$", answer)
    assert set(allowed.split(b", ")) == {b"GET", b"HEAD"}
    assert b"secret" not in answer, "nothing is echoed"


@pytest.mark.parametrize(
    "request_",
    [
        b"\x00\x01\x02\x03\r\n\r\n",
        b"GET /v1/hub HTTP/9.9\r\n\r\n",
        b"GET /v1/hub HTTP/1.1\r\n" + b"X: y\r\n" * 20_000 + b"\r\n",
        b"GET /v1/hub HTTP/1.1\r\nX: " + b"y" * 200_000 + b"\r\n\r\n",
        b"GET /v1/hub HTTP/1.1\r\nHost: x\r\nX: a\r\n b\x00\r\n\r\n",
        b"GET /\xff\xfe HTTP/1.1\r\nHost: x\r\n\r\n",
        b"POST /v1/leases HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n",
        b"POST /v1/leases HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n{}   ",
        b"POST /v1/leases HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",  # somebody who expects TLS
    ],
    ids=["binary", "version", "headers", "header", "control", "path", "negative", "lengths", "chunk", "tls"],
)
def test_broken_requests_do_not_hurt(server: tuple[Hub, str], request_: bytes) -> None:
    answer = raw(server[1], request_)
    if answer:
        assert status_of(answer) in (200, 400, 401)
        assert b"Traceback" not in answer
    assert httpx.get(f"{server[1]}/v1/hub").status_code == 200


def test_head_says_the_same_without_a_body(server: tuple[Hub, str]) -> None:
    for path in ("/v1/hub", "/v1/stats", "/healthz", "/v1/blobs/" + digest_bytes(b"")):
        got, head = httpx.get(server[1] + path), httpx.head(server[1] + path)
        assert (head.status_code, head.content) == (got.status_code, b"")
        assert head.headers["content-type"] == got.headers["content-type"]


def test_files_cannot_be_rendered_in_a_browser(server: tuple[Hub, str]) -> None:
    """A volunteer could return a web page. Nobody who follows a link to it may end up running it as this hub."""
    hub, url = server
    page = b"<html><script>steal()</script>" * 100
    digest = hub.blobs.put(page)
    with hub.db.write() as tx:
        hub._publish_blob(tx, digest)
    whole = {"Accept": "text/html"}
    for headers, status in ((whole, 200), ({"Range": "bytes=0-99"}, 206), ({"Range": "bytes=0-9,20-29"}, 206)):
        answer = httpx.get(f"{url}/v1/blobs/{digest}", headers=headers)
        assert answer.status_code == status
        assert answer.headers["content-type"].partition(";")[0] in ("application/octet-stream", "multipart/byteranges")
        assert answer.headers["content-disposition"].startswith("attachment")
        assert answer.headers["x-content-type-options"] == "nosniff"
        assert answer.headers["content-security-policy"] == "default-src 'none'; sandbox"
        assert "set-cookie" not in answer.headers
    assert httpx.get(f"{url}/v1/blobs/{digest}").content == page
    for odd in ("bytes=9999999-", "bytes=5-1", "lines=1-2", "bytes=" + "0-1," * 500 + "2-3"):
        assert httpx.get(f"{url}/v1/blobs/{digest}", headers={"Range": odd}).status_code in (200, 400, 416)


def test_anybody_may_read_and_nobody_may_write_from_another_site(server: tuple[Hub, str]) -> None:
    headers = {"Origin": "https://evil.example"}
    assert httpx.get(f"{server[1]}/v1/stats", headers=headers).headers["access-control-allow-origin"] == "*"
    preflight = {**headers, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "csci-identity"}
    answer = httpx.options(f"{server[1]}/v1/leases", headers=preflight)
    assert answer.status_code == 405
    assert "access-control-allow-origin" not in answer.headers


def test_a_missing_file_is_the_hubs_problem(wire: Wire, caplog: pytest.LogCaptureFixture) -> None:
    digest = wire.world.hub.blobs.put(b"about to be lost")
    with wire.world.hub.db.write() as tx:
        wire.world.hub._publish_blob(tx, digest)
    wire.world.hub.blobs.delete(digest)
    answer = wire.ask("GET", f"/v1/blobs/{digest}")
    assert (answer.status, answer.json) == (503, {"error": "this file is missing from the hub's disk"})
    assert "missing from the disk; restore it from a backup" in caplog.text


def test_a_computation_whose_description_is_lost(wire: Wire) -> None:
    """After an incomplete restore, for example. Everything else about it is in the database."""
    run = wire.world.submit(simple_graph())
    wire.world.hub.blobs.delete(str(wire.world.one("SELECT manifest FROM runs")))
    answer = wire.ask("GET", f"/v1/runs/{run}")
    assert (answer.status, answer.json) == (
        503,
        {"error": "the description of this computation is missing from the hub's disk"},
    )
    assert wire.ask("GET", "/v1/runs").status == 200


# --- proxies --------------------------------------------------------------------------------------------

HOME, OTHER, PROXY, OUTER = "198.51.100.7", "192.0.2.9", "10.0.0.2", "10.0.0.1"


@pytest.mark.parametrize(
    ("trusted", "peer", "forwarded", "caller"),
    [
        pytest.param([], HOME, [], HOME, id="no proxy"),
        pytest.param([], HOME, [OTHER], HOME, id="somebody who claims to be a proxy"),
        pytest.param([PROXY], HOME, [OTHER], HOME, id="somebody who claims to be our proxy"),
        pytest.param([PROXY], PROXY, [HOME], HOME, id="through our proxy"),
        pytest.param([PROXY], PROXY, [f"{OTHER}, {HOME}"], HOME, id="with a forged past"),
        pytest.param([PROXY], PROXY, [f"{PROXY}, {OTHER}, {HOME}"], HOME, id="with our proxy in a forged past"),
        pytest.param([PROXY], PROXY, [OTHER, HOME], HOME, id="with a forged past in a header of its own"),
        pytest.param(["10.0.0.0/8"], PROXY, [f"{OTHER}, {HOME}, {OUTER}"], HOME, id="through two of our proxies"),
        pytest.param([PROXY], PROXY, [f"{HOME}, {OUTER}"], OUTER, id="through a proxy we do not know"),
        pytest.param([PROXY], PROXY, [], PROXY, id="our proxy itself"),
        pytest.param([PROXY], PROXY, [" , ,"], PROXY, id="nothing but commas"),
        pytest.param([PROXY], PROXY, [f"{HOME}, unknown"], PROXY, id="a caller our proxy cannot name"),
        pytest.param([PROXY], PROXY, [f"{HOME}, 1.2.3.4:5678"], PROXY, id="an address with a port, new every time"),
        pytest.param([PROXY], f"::ffff:{PROXY}", [HOME], HOME, id="IPv4 on an IPv6 socket"),
        pytest.param([PROXY], PROXY, [f"::ffff:{HOME}"], HOME, id="IPv4 written as IPv6"),
        pytest.param(["fd00::/8"], "fd00::1", ["2001:db8::7"], "2001:db8::7", id="IPv6"),
        pytest.param([PROXY], PROXY, [", ".join([HOME] * 3000)], HOME, id="a long list"),
        pytest.param([PROXY], "testclient", [HOME], "", id="a peer without an address"),
    ],
)
def test_who_is_calling(tmp_path: Path, trusted: list[str], peer: str, forwarded: list[str], caller: str) -> None:
    """Volunteers on one network count as one opinion, so nobody may choose what network they are on."""
    world = World(tmp_path / "hub", trusted_proxies=trusted)
    wire = Wire(world)
    who = Identity.generate()
    headers = list(wire.headers(who, "POST", "/v1/workers", REGISTER).items())
    headers += [("X-Forwarded-For", value) for value in forwarded] + [
        ("X-Real-IP", OTHER),
        ("Forwarded", f"for={OTHER}"),
    ]
    assert wire.ask("POST", "/v1/workers", REGISTER, headers, peer=peer).status == 200
    assert world.one("SELECT network FROM workers WHERE id = ?", who.id) == world.hub.network_of(caller)
    wire.close()
    world.hub.close()


# --- too much of everything -----------------------------------------------------------------------------


def test_the_rate_limiter(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(app, "time", SimpleNamespace(monotonic=lambda: now[0]))
    limiter = app.RateLimiter(rate=2, burst=5)
    assert [limiter.allow("a") for _ in range(7)] == [True] * 5 + [False] * 2
    assert limiter.allow("b"), "one network does not use up another's share"
    now[0] += 1
    assert [limiter.allow("a") for _ in range(3)] == [True, True, False]
    now[0] += 1000
    assert [limiter.allow("a") for _ in range(6)] == [True] * 5 + [False], "nobody saves up more than a burst"
    for number in range(100_001):
        limiter.allow(str(number))
    assert limiter.allow("a"), "and it forgets rather than grows without limit"


def test_a_crowd_from_one_network_is_slowed_down_before_it_costs_anything(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app, "time", SimpleNamespace(monotonic=lambda: 0.0))
    alice = wire.world.join("alice")
    path = "/v1/leases/" + "0" * 32 + "/heartbeat"
    statuses = [wire.signed(alice, "POST", path, peer=f"8.8.8.{n % 250}").status for n in range(310)]
    assert statuses == [404] * 300 + [429] * 10
    forged = wire.ask("POST", path, b"{}", {H_NONCE: new_nonce()}, peer="8.8.8.1")
    assert forged.status == 429, "checked before any signature, which would cost more"
    assert wire.signed(alice, "POST", path, peer="192.0.2.1").status == 404


def test_a_proxy_for_the_web_does_not_lead_to_a_hub_on_this_computer(
    server: tuple[Hub, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    hub, url = server
    assert HubClient(url, KnownHubs(tmp_path / "known.json")).info().hub == hub.id


def test_requests_do_not_use_up_file_descriptors(wire: Wire) -> None:
    for _ in range(2 * app.THREADS):
        assert wire.ask("GET", "/v1/stats").status == 200
        assert wire.signed(wire.world.scientist, "POST", "/v1/runs/none/cancel").status == 404
    assert len(wire.world.hub.db._idle) <= 2, "one after the other, they share a connection"


def test_visitors_cannot_keep_volunteers_waiting(wire: Wire, monkeypatch: pytest.MonkeyPatch) -> None:
    """Some pages take a while to put together, and anybody can ask for them as often as they like."""
    world, enough, stuck = wire.world, threading.Event(), []
    monkeypatch.setattr(world.hub.log, "publish", lambda: enough.wait(30) and "done")
    alice = world.join("alice")
    crowd = [wire.begin("GET", "/v1/log/checkpoint") for _ in range(5 * app.THREADS)]
    answered = threading.Thread(
        target=lambda: stuck.append(wire.signed(alice, "POST", "/v1/leases/1/heartbeat").status)
    )
    answered.start()
    answered.join(10)
    enough.set()
    assert stuck == [404]
    assert {visitor.answer().status for visitor in crowd} == {200}


def test_the_hub_works_through_all_of_this(server: tuple[Hub, str]) -> None:
    """Last in this file: the server that took all that abuse is as good as new."""
    hub, url = server
    nonce = new_nonce()
    answer = httpx.get(f"{url}/v1/hub", headers={H_NONCE: nonce})
    assert json.loads(answer.content)["hub"] == hub.id
    assert H_HUB_SIGNATURE in answer.headers
    report = httpx.get(f"{url}/healthz")
    assert (report.status_code, report.json()["checks"]["referee"]) == (200, True)


def test_a_proxy_that_sends_files_itself_only_learns_which(wire: Wire) -> None:
    """See tests/deploy/test_caddy.py for the other half. Whoever is no such proxy gets the file, or would get nothing."""
    hub = wire.world.hub
    digest = hub.blobs.put(b"a large kernel")
    with hub.db.write() as tx:
        hub._publish_blob(tx, digest)
    path, undecided = f"/v1/blobs/{digest}", f"/v1/blobs/{hub.blobs.put(b'undecided')}"
    where = f"/csci-files/{digest[7:9]}/{digest[9:]}"
    usual = hub.config.model_copy(update={"trusted_proxies": ("203.0.113.0/24",)})
    for sends_files, peer, told in (
        (True, "203.0.113.7", where),
        (True, "198.51.100.1", None),
        (False, "203.0.113.7", None),
    ):
        hub.config = usual.model_copy(update={"proxy_sends_files": sends_files})
        answer = wire.ask("GET", path, peer=peer)
        assert answer.headers.get("x-accel-redirect") == told
        assert answer.body == (b"" if told else b"a large kernel")
        assert answer.headers["etag"] == f'"{digest}"'
        secret = wire.ask("GET", undecided, peer=peer)
        assert (secret.status, "x-accel-redirect" in secret.headers) == (404, False)
