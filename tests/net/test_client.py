"""A client between a hub and everything that is not the hub: impostors, broken proxies and plain bad luck."""

from __future__ import annotations

import contextlib
import gzip
import json
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from csci import client as client_module
from csci.blobs import BlobMismatch, BlobStore, BlobTooLarge
from csci.canonical import digest_bytes
from csci.client import (
    HubBusy,
    HubClient,
    HubKeyChanged,
    HubRefused,
    HubUnreachable,
    InsecureHub,
    KnownHubs,
    normalise_url,
    printable,
)
from csci.identity import Identity
from csci.protocol import LeaseReply
from csci.transport import H_IDENTITY, H_NONCE
from csci.worker.witness import Witness
from tests.hub.world import simple_graph
from tests.net.support import URL, FakeHub, Network, Wire, endless, response

HEARTBEAT = "/v1/leases/" + "1" * 32 + "/heartbeat"


@pytest.fixture
def me() -> Identity:
    return Identity.generate()


@pytest.fixture
def client(fake: FakeHub, me: Identity, tmp_path: Path) -> HubClient:
    client = Network(fake).client(tmp_path, me)
    client.info()
    return client


# --- who is speaking ------------------------------------------------------------------------------------


def test_first_contact_pins_the_key(fake: FakeHub, tmp_path: Path) -> None:
    known = KnownHubs(tmp_path / "known.json")
    Network(fake).client(tmp_path).info()
    assert known.get(URL) == fake.key.id
    impostor = FakeHub()
    impostor.key = Identity.generate()
    with pytest.raises(HubKeyChanged, match=r"remove the old key from .*known\.json"):
        Network(impostor).client(tmp_path).info()
    assert known.get(URL) == fake.key.id


def test_commands_that_get_to_know_a_hub_at_the_same_moment(tmp_path: Path) -> None:
    """Windows does not replace a file that somebody is reading. The demo submits two computations at once, and one failed."""
    known = KnownHubs(tmp_path / "known.json")

    def meet(_: int) -> str | None:
        known.pin(URL, "the key")
        return known.get(URL)

    with ThreadPoolExecutor(4) as pool:
        assert set(pool.map(meet, range(100))) == {"the key"}
    assert [path.name for path in tmp_path.iterdir()] == ["known.json"]


def test_an_impostor_with_the_hubs_words_but_not_its_key(fake: FakeHub, tmp_path: Path) -> None:
    impostor = FakeHub()
    impostor.key = Identity.generate()
    impostor.usual["hub"] = lambda _: fake.info()  # says "I am that hub", and signs with a key of its own
    for contact in range(2):
        with pytest.raises(HubUnreachable, match="without proof"):
            Network(impostor).client(tmp_path).info()
        assert KnownHubs(tmp_path / "known.json").get(URL) == (fake.key.id if contact else None)
        Network(fake).client(tmp_path).info()


def test_somebody_who_only_claims_to_be_another_hub_changes_nothing(fake: FakeHub, tmp_path: Path) -> None:
    """A new key is worth an alarm if its owner is really there. Without a signature it is just noise."""
    Network(fake).client(tmp_path).info()
    claim = json.dumps(fake.info(hub=Identity.generate().id)).encode()
    fake.replies["hub"] = [response(200, claim)]
    with pytest.raises(HubUnreachable, match="without proof"):
        Network(fake).client(tmp_path).info()


PAGE = b"<html><h1>Please sign in to this network</h1></html>"


@pytest.mark.parametrize("status", [200, 204, 301, 302, 307, 400, 401, 403, 404, 410, 413, 429, 502, 503])
@pytest.mark.parametrize(
    "body", [PAGE, b'{"error":"this task is already accepted"}', b""], ids=["HTML", "JSON", "empty"]
)
def test_nothing_unsigned_counts(fake: FakeHub, client: HubClient, status: int, body: bytes) -> None:
    fake.usual["heartbeat"] = lambda _: response(status, body, {"Location": "http://evil.example/"})
    before = len(fake.heard)
    with pytest.raises(HubUnreachable, match=rf"HTTP {status}\) that is not signed") as caught:
        client.post(HEARTBEAT)
    assert not isinstance(caught.value, HubRefused)
    assert len(fake.heard) == before + 1, "neither repeated nor redirected"


def test_somebody_elses_signature_does_not_count(fake: FakeHub, client: HubClient, tmp_path: Path) -> None:
    impostor = FakeHub()
    impostor.key = Identity.generate()
    fake.replies["heartbeat"] = [lambda request: impostor.sign(request, (410, {"error": "stop"}))]
    with pytest.raises(HubUnreachable, match="not signed"):
        client.post(HEARTBEAT)


def test_an_old_answer_does_not_count(fake: FakeHub, client: HubClient) -> None:
    old: list[httpx.Response] = []

    def remember(request: httpx.Request) -> httpx.Response:
        old.append(fake.sign(request, (410, {"error": "stop"})))
        return fake.sign(request, (410, {"error": "stop"}))

    fake.replies["heartbeat"] = [remember, lambda _: old[0]]
    with pytest.raises(HubRefused):
        client.post(HEARTBEAT)
    with pytest.raises(HubUnreachable, match="not signed"):
        client.post(HEARTBEAT)


# --- somebody in between who can talk to the real hub ---------------------------------------------------


class Relay:
    """Passes everything on, except that some questions are replaced by others under the same nonce."""

    def __init__(self, wire: Wire) -> None:
        self.wire = wire
        self.key = Identity.generate()
        self.swap: tuple[str, str] | None = None
        self.as_myself = False
        self.break_signature = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, headers = request.url.path, dict(request.headers.items())
        if path == "/v1/hub":
            return self.wire(request)
        if self.as_myself:
            own = self.wire.headers(self.key, request.method, path, request.read())
            question = httpx.Request(request.method, request.url, headers=own, content=request.read())
        elif self.break_signature:
            question = httpx.Request(
                request.method, request.url, headers={**headers, "Csci-Signature": "AAAA"}, content=request.read()
            )
        elif self.swap is not None:
            nonce = {H_NONCE: headers[H_NONCE.lower()], H_IDENTITY: headers.get(H_IDENTITY.lower(), "")}
            question = httpx.Request(self.swap[0], URL + self.swap[1], headers=nonce)
        else:
            question = request
        return self.wire(question)


@pytest.fixture
def relay(wire: Wire) -> Relay:
    return Relay(wire)


def test_genuine_answers_to_other_questions_do_not_count(wire: Wire, relay: Relay, tmp_path: Path) -> None:
    """The hub signed every one of these answers, seconds ago and with our nonce. Just not to us."""
    alice = wire.world.join("alice")
    wire.world.submit(simple_graph())
    (grant,) = wire.world.lease(alice)
    client = Network(relay).client(tmp_path, alice, clock=wire.world.clock)
    lease = f"/v1/leases/{grant.lease}"
    assert client.post(f"{lease}/heartbeat") == {}
    for swap in [
        ("GET", "/v1/runs/no-such-run"),  # "no such run" would pass for "no such lease"
        ("GET", "/v1/stats"),  # any success would pass for "your vote was counted"
        ("POST", "/v1/leases/" + "0" * 32 + "/heartbeat"),
        ("GET", f"{lease}/result"),
    ]:
        relay.swap = swap
        for request in ("heartbeat", "result"):
            with pytest.raises(HubUnreachable, match="not signed"):
                client.post(f"{lease}/{request}")
    relay.swap, relay.as_myself = None, True  # asks about Alice's lease in its own name: "no such lease"
    with pytest.raises(HubUnreachable, match="not signed"):
        client.post(f"{lease}/heartbeat")
    relay.as_myself, relay.break_signature = False, True  # the one thing it can provoke: "sign again"
    with pytest.raises(HubBusy, match="signature does not match"):
        client.post(f"{lease}/heartbeat")
    relay.break_signature = False
    assert client.post(f"{lease}/heartbeat") == {}


def test_nobody_in_between_can_frame_an_honest_hub(wire: Wire, relay: Relay, tmp_path: Path) -> None:
    """A proof about other sizes proves nothing. It must not look as if the hub had rewritten its log."""

    def meddle(request: httpx.Request) -> httpx.Response:
        relay.swap = ("GET", "/v1/log/consistency/1/2") if "consistency" in request.url.path else None
        return relay(request)

    def witness(network: Callable[[httpx.Request], httpx.Response]) -> Witness:
        return Witness(Network(network).client(tmp_path, clock=wire.world.clock), tmp_path / "state")

    wire.world.submit(simple_graph())
    assert witness(wire).update().size == 1
    for number in range(7):
        wire.world.submit(simple_graph(args=[number]))
    with pytest.raises(HubUnreachable, match="not signed"):
        witness(meddle).update()
    assert [file.suffix for file in (tmp_path / "state").iterdir()] == [".checkpoint"], "no accusation"
    assert witness(wire).update().size == 8


# --- clocks ---------------------------------------------------------------------------------------------


def test_a_clock_that_jumps_is_set_right_once(wire: Wire, tmp_path: Path) -> None:
    alice, offset = wire.world.join("alice"), [0.0]
    client = Network(wire).client(tmp_path, alice, clock=lambda: wire.world.clock() + offset[0])
    client.info()
    for jump in (0, 5 * 86400, -5 * 86400, 10**9, -(10**9) * 3):  # asleep, set back, and nonsense
        offset[0] = jump
        assert client.post("/v1/workers", _register())["name"] == "alice"


def _register() -> Any:
    from csci.protocol import RegisterRequest

    return RegisterRequest(name="alice", platform="other")


def test_a_signature_that_is_never_accepted_is_not_tried_forever(fake: FakeHub, client: HubClient) -> None:
    fake.usual["heartbeat"] = (401, {"error": "the signature does not match the request"})
    with pytest.raises(HubBusy, match="does not match") as caught:
        client.post(HEARTBEAT)
    assert caught.value.status == 401
    assert len({heard.headers[H_NONCE] for heard in fake.named("heartbeat")}) == len(fake.named("heartbeat")) == 2


def test_an_impostor_during_the_check_of_the_clock_is_no_new_hub(fake: FakeHub, client: HubClient) -> None:
    impostor = FakeHub()
    impostor.key = Identity.generate()
    fake.replies["heartbeat"] = [(401, {"error": "too far from the hub's clock"})]
    fake.replies["hub"] = [lambda request: impostor.sign(request, impostor.info())]
    with pytest.raises(HubUnreachable, match="now claims to be"):
        client.post(HEARTBEAT)
    assert client.post(HEARTBEAT) == {}


def test_a_repeated_request_is_signed_again(wire: Wire, tmp_path: Path) -> None:
    """Some proxies send a request twice when a connection breaks. The hub refuses the copy, and we never see the original."""
    alice = wire.world.join("alice")

    def stutter(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            wire(request)
        return wire(request)

    faults = [stutter]
    network = Network(wire, [lambda request: faults.pop()(request) if faults and request.method == "POST" else None])
    client = network.client(tmp_path, alice, clock=wire.world.clock)
    assert client.post("/v1/workers", _register())["name"] == "alice"


# --- what the hub says ----------------------------------------------------------------------------------


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 507])
def test_trouble_that_passes(fake: FakeHub, client: HubClient, status: int) -> None:
    fake.replies["heartbeat"] = [(status, {"error": "come back later"})]
    with pytest.raises(HubBusy, match=r"^the hub says: come back later$") as caught:
        client.post(HEARTBEAT)
    assert isinstance(caught.value, HubUnreachable)
    assert caught.value.status == status


@pytest.mark.parametrize("status", [400, 403, 404, 409, 410, 413])
def test_refusals_that_stay(fake: FakeHub, client: HubClient, status: int) -> None:
    fake.replies["heartbeat"] = [(status, {"error": "no"})]
    with pytest.raises(HubRefused, match="no") as caught:
        client.post(HEARTBEAT)
    assert not isinstance(caught.value, HubUnreachable)
    assert caught.value.status == status


@pytest.mark.parametrize("nonsense", [b"", b"\xff\xfe", PAGE, b'{"a":1,"a":2}', b"[" * 50_000, b"1.5"])
def test_signed_nonsense_is_not_a_crash(fake: FakeHub, client: HubClient, nonsense: bytes) -> None:
    fake.replies["heartbeat"] = [nonsense, (410, nonsense)]
    with pytest.raises(HubUnreachable, match="cannot read"):
        client.post(HEARTBEAT)
    with pytest.raises(HubRefused, match="HTTP 410"):
        client.post(HEARTBEAT)
    fake.replies["hub"] = [nonsense]
    with pytest.raises(HubUnreachable, match="does not look like a csci hub"):
        client.info()
    fake.replies["checkpoint"] = [nonsense]
    with pytest.raises(ValueError):
        client.proof("/v1/log/checkpoint")


@pytest.mark.parametrize("reply", [{}, {"proof": 5}, {"proof": ["?"]}, {"proof": [7]}, [], {"proof": None}])
def test_something_else_instead_of_a_proof(fake: FakeHub, client: HubClient, reply: Any) -> None:
    fake.usual["consistency"] = reply
    with pytest.raises(ValueError):
        client.proof("/v1/log/consistency/1/2")


@pytest.mark.parametrize("field", ["name", "version", "runtime"])
@pytest.mark.parametrize("text", ["\x1b[2J\x1b]0;pwned\x07", "a\nb", "\u202egnp.exe", "x" * 201, ""])
def test_a_hub_cannot_reach_into_the_terminal_by_introducing_itself(
    fake: FakeHub, tmp_path: Path, field: str, text: str
) -> None:
    fake.usual["hub"] = lambda _: fake.info(**{field: text})
    with pytest.raises(HubUnreachable, match="does not look like a csci hub"):
        Network(fake).client(tmp_path).info()


def test_nor_by_refusing(fake: FakeHub, client: HubClient) -> None:
    fake.replies["heartbeat"] = [(410, {"error": "\x1b[31mred\r\nalert\x07" + "!" * 1000})]
    with pytest.raises(HubRefused) as caught:
        client.post(HEARTBEAT)
    assert str(caught.value).isprintable()
    assert len(str(caught.value)) <= 500
    assert printable("tab\there\u2028and \x9b31m") == "tab here and  31m"


# --- broken lines ---------------------------------------------------------------------------------------


def test_rubbish_is_not_discussed_item_by_item() -> None:
    """An explanation for each of ten million mistakes would take gigabytes, on the computer of somebody who wants to help."""
    with pytest.raises(ValidationError) as caught:
        LeaseReply.from_wire({"leases": [0] * 10**5, "retry_after": 0, "waiting": {}, "drained": False})
    assert caught.value.error_count() == 1


def test_too_much(fake: FakeHub, client: HubClient) -> None:
    """Parsed, a megabyte of brackets takes thirty. A hub once made a harness use six gigabytes, whatever its limit was."""
    small, work = client_module.MAX_SMALL_BYTES, client_module.MAX_WORK_BYTES
    for ask, limit in (
        (client.post, small),
        (client.proof, small),
        (lambda path: client.post(path, None, work), work),
        (lambda path: client.get(path, 20 * 2**20), 20 * 2**20),
    ):
        taken = []

        def body(taken: list[int] = taken) -> Iterator[bytes]:
            for piece in endless(b"x" * 2**20):
                taken.append(len(piece))
                yield piece

        fake.replies["heartbeat"] = [response(200, body())]
        with pytest.raises(HubUnreachable, match="unreasonably large"):
            ask(HEARTBEAT)
        assert sum(taken) == limit + 2**20


def slowly(piece: bytes = b"x") -> Iterator[bytes]:
    while True:
        time.sleep(0.01)
        yield piece


def test_too_slow(fake: FakeHub, client: HubClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """One byte now and then keeps a connection alive forever, and with it the thread that waits for the rest."""
    monkeypatch.setattr(client_module, "PATIENCE_SECONDS", 0.1)
    fake.replies["heartbeat"] = [response(200, slowly())]
    with pytest.raises(HubUnreachable, match="takes unreasonably long"):
        client.post(HEARTBEAT)
    fake.replies["blobs"] = [response(200, slowly())]
    with pytest.raises(HubUnreachable, match="takes unreasonably long"):
        client.download(digest_bytes(b"x"), BlobStore(tmp_path / "blobs"), 10**9)


def test_a_hub_gets_time_to_digest_a_large_request(fake: FakeHub, me: Identity, tmp_path: Path) -> None:
    """Checking a graph of 50,000 tasks takes a small server a minute. Whoever gives up on it early submits it twice."""
    seconds: list[float] = []
    client = Network(fake, [lambda request: seconds.append(request.extensions["timeout"]["read"])]).client(tmp_path, me)
    client.post(HEARTBEAT)
    usual = seconds[-1]
    client.upload("/v1/leases/x/outputs", b"x" * 18_000_000)
    assert seconds[-1] == usual + 72
    client.upload("/v1/leases/x/outputs", b"x" * 200_000_000)
    assert seconds[-1] == client_module.LONGEST_SILENCE_SECONDS


def test_nothing_is_unpacked(fake: FakeHub, client: HubClient) -> None:
    """A stranger could send a megabyte that unpacks to a gigabyte."""
    bomb = gzip.compress(b"0" * 10**7)

    def packed(request: httpx.Request) -> httpx.Response:
        answer = fake.sign(request, bomb)
        answer.headers["Content-Encoding"] = "gzip"
        return answer

    fake.replies["heartbeat"] = [packed]
    with pytest.raises(HubUnreachable, match="cannot read"):
        client.post(HEARTBEAT, None, len(bomb))


def whole_request(connection: socket.socket) -> bytes:
    """Hanging up on somebody who is still talking makes Windows forget what was said to them."""
    data = connection.recv(65536)
    while data:
        head, end, body = data.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)content-length: *(\d+)", head)
        if end and len(body) >= (int(length[1]) if length else 0):
            break
        if not (more := connection.recv(65536)):
            break
        data += more
    return data


class Line:
    """A server without manners: for every connection it sends the next of ``scripts`` and hangs up."""

    def __init__(self) -> None:
        self.scripts: list[Iterable[bytes]] = []
        self.requests: list[bytes] = []
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._socket.getsockname()[1]}"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._socket.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(5)
                try:
                    self.requests.append(whole_request(connection))
                    for piece in self.scripts.pop(0) if self.scripts else ():
                        connection.sendall(piece)
                except OSError:
                    pass

    def close(self) -> None:
        self._socket.close()


@pytest.fixture
def line() -> Iterator[Line]:
    line = Line()
    yield line
    line.close()


def silent() -> Iterator[bytes]:
    time.sleep(1.0)
    yield from ()


def hesitant() -> Iterator[bytes]:
    yield b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"
    time.sleep(1.0)
    yield b"cde"


BROKEN: dict[str, Callable[[], Iterable[bytes]]] = {
    "nothing": lambda: [],
    "noise": lambda: [b"\x00\x01\x02\x03\x04" * 100],
    "another protocol": lambda: [b"SSH-2.0-OpenSSH_10.2\r\n"],
    "half a header": lambda: [b"HTTP/1.1 200 OK\r\nContent-Le"],
    "half a body": lambda: [b'HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{"hub":'],
    "half a chunk": lambda: [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nabc"],
    "a bad chunk": lambda: [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n"],
    "two lengths": lambda: [b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"],
    "a negative length": lambda: [b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nab"],
    "a header without end": lambda: [b"HTTP/1.1 200 OK\r\nX: ", *[b"y" * 65536] * 10],
    "a strange status": lambda: [b"HTTP/1.1 999 \xff\xfe\r\nContent-Length: 0\r\n\r\n"],
    "strange headers": lambda: [b"HTTP/1.1 200 OK\r\nCsci-Hub-Signature: \xff\xfe\r\nContent-Length: 2\r\n\r\n{}"],
    "silence": silent,
    "silence in the middle": hesitant,
}


@pytest.mark.parametrize("script", BROKEN.values(), ids=BROKEN.keys())
def test_whatever_the_line_does_is_a_network_problem(
    line: Line, tmp_path: Path, script: Callable[[], Iterable[bytes]]
) -> None:
    line.scripts = [script(), script()]
    http = httpx.Client(timeout=0.3, headers={"Accept-Encoding": "identity"})
    client = HubClient(line.url, KnownHubs(tmp_path / "known.json"), http=http)
    with pytest.raises(HubUnreachable) as caught:
        client.info()
    assert str(caught.value).isprintable()
    assert not str(caught.value).endswith(": "), "says what went wrong"
    store = BlobStore(tmp_path / "blobs")
    with pytest.raises((HubUnreachable, BlobMismatch)):
        client.download(digest_bytes(b"x"), store, 10_000)
    assert (list(store), list((tmp_path / "blobs" / "incoming").iterdir())) == ([], [])


def test_nobody_there(line: Line, tmp_path: Path) -> None:
    line.close()
    client = HubClient(line.url, KnownHubs(tmp_path / "known.json"))
    with pytest.raises(HubUnreachable, match="cannot reach"):
        client.info()


def test_a_redirect_is_not_followed(line: Line, me: Identity, fake: FakeHub, tmp_path: Path) -> None:
    """Whoever could redirect us would get to see what we signed, and could answer in the hub's place."""
    known = KnownHubs(tmp_path / "known.json")
    known.pin(line.url, fake.key.id)
    line.scripts = [[f"HTTP/1.1 307 Go\r\nLocation: {line.url}/elsewhere\r\nContent-Length: 0\r\n\r\n".encode()]] * 2
    client = HubClient(line.url, known, me)
    with pytest.raises(HubUnreachable, match="HTTP 307"):
        client.post(HEARTBEAT)
    assert len(line.requests) == 1
    request = line.requests[0].lower()
    assert b"accept-encoding: identity\r\n" in request
    assert b"content-length: 2\r\n" in request
    assert b"transfer-encoding" not in request


# --- files ----------------------------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path: Path) -> BlobStore:
    return BlobStore(tmp_path / "blobs")


def test_a_file_that_is_not_what_it_should_be(fake: FakeHub, client: HubClient, store: BlobStore) -> None:
    data = b"the kernel"
    digest = digest_bytes(data)
    for wrong in (b"", data[:-1], data + b"!", b"another kernel"):
        fake.replies["blobs"] = [response(200, wrong)]
        with pytest.raises(BlobMismatch):
            client.download(digest, store, 100)
    for status in (404, 500, 302, 206):
        fake.replies["blobs"] = [response(status, data)]
        with pytest.raises(HubUnreachable, match=f"HTTP {status}"):
            client.download(digest, store, 100)
    assert (list(store), list((store.root / "incoming").iterdir())) == ([], [])
    fake.blobs[digest] = data
    client.download(digest, store, len(data))
    assert store.get(digest) == data


def test_a_file_that_is_too_large(fake: FakeHub, client: HubClient, store: BlobStore) -> None:
    taken = []

    def body() -> Iterator[bytes]:
        for piece in endless(b"x" * 1000):
            taken.append(piece)
            yield piece

    fake.replies["blobs"] = [response(200, body(), {"Content-Length": "1000000"}), response(200, body())]
    with pytest.raises(BlobTooLarge):
        client.download(digest_bytes(b"x"), store, 5000)
    assert taken == [], "announced, so not even begun"
    with pytest.raises(BlobTooLarge):
        client.download(digest_bytes(b"x"), store, 5000)
    assert len(taken) == 6, "not announced, so stopped as soon as it is too much"
    assert list((store.root / "incoming").iterdir()) == []


def test_a_download_stops_on_request(fake: FakeHub, client: HubClient, store: BlobStore) -> None:
    cancel = threading.Event()

    def body() -> Iterator[bytes]:
        for number, piece in enumerate(endless(b"x")):
            if number == 3:
                cancel.set()
            yield piece

    fake.replies["blobs"] = [response(200, body())]
    with pytest.raises(HubUnreachable, match="stopped on request"):
        client.download(digest_bytes(b"x"), store, 10**9, cancel)


def test_an_upload_stops_on_request(fake: FakeHub, me: Identity, tmp_path: Path) -> None:
    cancel, sent = threading.Event(), []

    class SlowLine(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            for piece in request.stream:  # type: ignore[union-attr]
                sent.append(len(piece))
                cancel.set()
            raise AssertionError("the upload went on")

    known = KnownHubs(tmp_path / "known.json")
    known.pin(URL, fake.key.id)
    client = HubClient(URL, known, me, http=httpx.Client(transport=SlowLine()))
    with pytest.raises(HubUnreachable, match="stopped on request"):
        client.upload("/v1/leases/x/outputs", b"y" * 10**6, cancel)
    assert len(sent) == 1


# --- addresses ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("typed", "address"),
    [
        ("hub.example.org", "https://hub.example.org"),
        ("https://hub.example.org/", "https://hub.example.org"),
        ("HTTPS://Hub.Example.ORG:443", "https://hub.example.org"),
        ("https://hub.example.org:8443", "https://hub.example.org:8443"),
        ("localhost", "http://localhost"),
        ("localhost:8000", "http://localhost:8000"),
        ("http://LOCALHOST:80/", "http://localhost"),
        ("127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("192.168.1.5:8000", "http://192.168.1.5:8000"),
        ("[::1]:8000", "http://[::1]:8000"),
        ("[::1]", "http://[::1]"),
        ("printer.local", "http://printer.local"),
        ("8.8.8.8", "https://8.8.8.8"),
    ],
)
def test_one_hub_has_one_address(typed: str, address: str) -> None:
    """Its key is filed under it. A second spelling would be a second first contact, open to an impostor."""
    assert normalise_url(typed) == address
    assert normalise_url(address) == address


@pytest.mark.parametrize(
    "typed",
    [
        "",
        "ftp://hub.example.org",
        "file:///etc/passwd",
        "https://",
        "https://hub.example.org/hub",
        "https://hub.example.org?x=1",
        "https://hub.example.org#x",
        "https://user@hub.example.org",
        "https://user:secret@hub.example.org",
        "https://:secret@hub.example.org",
        "https://hub.example.org@evil.example",
        "https://hub.example.org:99999",
        "https://hub.example.org:port",
        "https://[::1",
        "https://hub example org",
        "https://hub\x1b[2J.example.org",
    ],
)
def test_what_is_not_an_address(typed: str) -> None:
    with pytest.raises(ValueError):
        normalise_url(typed)


@pytest.mark.parametrize("typed", ["http://hub.example.org", "http://8.8.8.8", "http://localhost.evil.example"])
def test_first_contact_needs_encryption(typed: str) -> None:
    with pytest.raises(InsecureHub, match="allow-http"):
        normalise_url(typed)
    assert normalise_url(typed, allow_http=True) == typed


@pytest.mark.parametrize("content", ["", "{", "[]", "5", '"x"', '{"http://localhost:1"'])
def test_a_damaged_list_of_known_hubs_is_not_an_empty_one(fake: FakeHub, tmp_path: Path, content: str) -> None:
    (tmp_path / "known.json").write_text(content)
    with pytest.raises(ValueError, match="not a JSON object"):
        Network(fake).client(tmp_path)
    assert (tmp_path / "known.json").read_text() == content


@pytest.mark.parametrize("name", ["a?b", "a#b", "a b", "%41", "../stats", "ä", "a/b", ""])
def test_reading_under_odd_names(wire: Wire, tmp_path: Path, name: str) -> None:
    """People mistype names. They should hear that there is no such thing, and not that the hub's signature is wrong."""
    client = Network(wire).client(tmp_path, clock=wire.world.clock)
    with contextlib.suppress(HubRefused):
        client.get(f"/v1/runs/{name}")


def test_names_that_cannot_be_asked_for(fake: FakeHub, client: HubClient) -> None:
    for path in ("/v1/runs/\udcff", "/v1/runs/a\x00b", "/v1/runs/" + "x" * 70_000):
        with pytest.raises(HubRefused, match="cannot exist"):
            client.get(path)


def test_no_signature_for_a_path_that_could_be_read_in_two_ways(client: HubClient, fake: FakeHub) -> None:
    for path in ("/v1/leases/../runs/x/cancel", "/v1/leases/%2e%2e", "/v1/leases?x", "/v1//leases"):
        with pytest.raises(ValueError, match="refusing to sign"):
            client.post(path)
    assert fake.named("leases") == []
