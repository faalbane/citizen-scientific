"""Who gets to say something to a hub, and how much of it the hub listens to before it knows who is speaking."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from csci.canonical import digest_bytes
from csci.hub import app
from csci.identity import Identity
from csci.transport import (
    H_BODY,
    H_HUB_SIGNATURE,
    H_IDENTITY,
    H_NONCE,
    H_SIGNATURE,
    H_TIMESTAMP,
    Question,
    body_hash,
    new_nonce,
    sign_request,
    verify_response,
)
from tests.hub.world import World, simple_graph
from tests.net.support import Wire, endless, eventually

LEASE = "0" * 32
BLOB = b"some output"
DIGEST = digest_bytes(BLOB)
ASK = b'{"memory_bytes":4000000000,"runtime":"%s","slots":1}'
EVERY_CHANGE = [
    ("POST", "/v1/workers"),
    ("POST", "/v1/leases"),
    ("POST", f"/v1/leases/{LEASE}/heartbeat"),
    ("POST", f"/v1/leases/{LEASE}/release"),
    ("POST", f"/v1/leases/{LEASE}/result"),
    ("PUT", f"/v1/leases/{LEASE}/outputs/{DIGEST}"),
    ("PUT", f"/v1/blobs/{DIGEST}"),
    ("POST", "/v1/runs"),
    ("POST", "/v1/runs/some-run-1/cancel"),
]


def ask_for_work() -> bytes:
    from csci.runtime.abi import RUNTIME_ID

    return ASK % RUNTIME_ID.encode()


# --- before anything is read ----------------------------------------------------------------------------


def unsigned(_: Wire, __: Identity, ___: str, ____: str) -> dict[str, str]:
    return {}


def signed_by_somebody_else(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return {**wire.headers(Identity.generate(), method, path, BLOB), H_IDENTITY: who.id}


def for_another_hub(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    now = int(wire.world.clock.time)
    return sign_request(who, Identity.generate().id, method, path, body_hash(BLOB), now, new_nonce())


def for_another_path(wire: Wire, who: Identity, method: str, _: str) -> dict[str, str]:
    return wire.headers(who, method, "/v1/leases/1/heartbeat", BLOB)


def for_another_method(wire: Wire, who: Identity, _: str, path: str) -> dict[str, str]:
    return wire.headers(who, "DELETE", path, BLOB)


def too_early(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return wire.headers(who, method, path, BLOB, late=-301)


def too_late(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return wire.headers(who, method, path, BLOB, late=301)


def with_another_body_hash(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return {**wire.headers(who, method, path, BLOB), H_BODY: body_hash(b"something else")}


def with_another_nonce(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return {**wire.headers(who, method, path, BLOB), H_NONCE: new_nonce()}


def without_a_nonce(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return {**wire.headers(who, method, path, BLOB), H_NONCE: ""}


def with_a_key_anybody_can_sign_for(wire: Wire, who: Identity, method: str, path: str) -> dict[str, str]:
    return {**wire.headers(who, method, path, BLOB), H_IDENTITY: "ed25519:01" + "00" * 31}


FORGERIES = [
    unsigned,
    signed_by_somebody_else,
    for_another_hub,
    for_another_path,
    for_another_method,
    too_early,
    too_late,
    with_another_body_hash,
    with_another_nonce,
    without_a_nonce,
    with_a_key_anybody_can_sign_for,
]


@pytest.mark.parametrize("forge", FORGERIES, ids=lambda forge: forge.__name__)
def test_forgeries_are_refused_before_their_body_is_read(
    wire: Wire, forge: Callable[[Wire, Identity, str, str], dict[str, str]]
) -> None:
    alice = wire.world.join("alice")
    for method, path in EVERY_CHANGE:
        attempt = wire.begin(method, path, [BLOB], forge(wire, alice, method, path))
        answer = attempt.answer()
        assert (answer.status, attempt.asked) == (401, False), (method, path, answer)
    assert wire.world.one("SELECT count(*) FROM nonces") == 0, "a forger must not be able to use up somebody's nonces"


def test_the_signature_is_checked_against_the_path_that_is_served(wire: Wire) -> None:
    """The framework puts its idea of the URL together from the Host header, which nobody signed."""
    alice = wire.world.join("alice")
    headers = wire.headers(alice, "POST", "/v1/leases", b"{}")
    for host in ("hub/v1/leases?", "hub/v1/leases#", "x@hub/v1/leases?a=", "hub", ""):
        path = "/v1/runs/some-run-1/cancel"
        assert wire.ask("POST", path, b"{}", {**headers, "Host": host}).status == 401


def test_a_request_works_once(wire: Wire) -> None:
    alice, body = wire.world.join("alice"), ask_for_work()
    wire.world.submit(simple_graph(3))
    headers = wire.headers(alice, "POST", "/v1/leases", body)
    first = wire.ask("POST", "/v1/leases", body, headers)
    assert (first.status, len(first.json["leases"])) == (200, 1)
    attempt = wire.begin("POST", "/v1/leases", body, headers)
    again = attempt.answer()
    # 401 and not a refusal: a proxy may have repeated the request, and an honest caller only has to sign another one.
    assert (again.status, attempt.asked, again.error) == (401, False, "this request was already received")
    assert wire.is_authentic(again, "POST", "/v1/leases", headers)
    assert wire.world.one("SELECT count(*) FROM leases") == 1


def test_a_nonce_belongs_to_whoever_used_it(wire: Wire) -> None:
    """Otherwise an eavesdropper could make somebody's next request fail by using its nonce first."""
    alice, mallory = wire.world.join("alice"), wire.world.join("mallory")
    headers, body = wire.headers(alice, "POST", "/v1/leases", ask_for_work()), ask_for_work()
    copied = sign_request(
        mallory,
        wire.world.hub.id,
        "POST",
        "/v1/leases",
        headers[H_BODY],
        int(headers[H_TIMESTAMP]),
        headers[H_NONCE],
    )
    assert wire.ask("POST", "/v1/leases", body, copied).status == 200
    assert wire.ask("POST", "/v1/leases", body, headers).status == 200


@pytest.mark.parametrize("late", [-299, 0, 299])
def test_clocks_need_not_agree_exactly(wire: Wire, late: int) -> None:
    alice, body = wire.world.join("alice"), ask_for_work()
    headers = wire.headers(alice, "POST", "/v1/leases", body, late=late)
    assert wire.ask("POST", "/v1/leases", body, headers).status == 200
    wire.world.pass_time(300)
    assert wire.ask("POST", "/v1/leases", body, headers).status == 401, "still remembered, or too old by now"


def test_strangers_and_other_peoples_leases_are_turned_away_unheard(wire: Wire) -> None:
    alice, mallory = wire.world.join("alice"), wire.world.join("mallory")
    wire.world.submit(simple_graph())
    (grant,) = wire.world.lease(alice)
    stranger = Identity.generate()
    for who, method, path, status in [
        (mallory, "POST", "/v1/runs", 403),
        (mallory, "PUT", f"/v1/blobs/{DIGEST}", 403),
        (stranger, "PUT", f"/v1/leases/{grant.lease}/outputs/{DIGEST}", 404),
        (mallory, "PUT", f"/v1/leases/{grant.lease}/outputs/{DIGEST}", 404),
        (mallory, "PUT", f"/v1/leases/{LEASE}/outputs/{DIGEST}", 404),
    ]:
        attempt = wire.begin(method, path, [BLOB], wire.headers(who, method, path, BLOB))
        assert (attempt.answer().status, attempt.asked) == (status, False), path


# --- while it is read -----------------------------------------------------------------------------------


def test_the_body_has_to_be_the_signed_one(wire: Wire) -> None:
    alice, body = wire.world.join("alice"), ask_for_work()
    wire.world.submit(simple_graph())
    for wrong in (b"", body[:-1], body + b" ", body.replace(b":1}", b":2}")):
        headers = wire.headers(alice, "POST", "/v1/leases", body)
        answer = wire.ask("POST", "/v1/leases", wrong, headers)
        assert (answer.status, answer.error) == (401, "the body does not match the signed request")
        assert wire.is_authentic(answer, "POST", "/v1/leases", headers)
    assert wire.world.one("SELECT count(*) FROM leases") == 0
    assert wire.signed(alice, "POST", "/v1/leases", body).json["leases"]


@pytest.mark.parametrize(
    ("path", "limit"),
    [
        ("/v1/workers", app.SMALL_BODY),
        ("/v1/leases", app.SMALL_BODY),
        (f"/v1/leases/{LEASE}/heartbeat", app.SMALL_BODY),
        (f"/v1/leases/{LEASE}/release", app.SMALL_BODY),
        (f"/v1/leases/{LEASE}/result", app.RESULT_BODY),
        ("/v1/runs", app.MANIFEST_BODY),
        ("/v1/runs/some-run-1/cancel", app.SMALL_BODY),
    ],
)
def test_endless_bodies_are_cut_short(wire: Wire, path: str, limit: int) -> None:
    attempt = wire.begin("POST", path, endless(), wire.headers(wire.world.scientist, "POST", path))
    answer = attempt.answer()
    assert (answer.status, answer.error) == (413, f"request body is larger than {limit} bytes")
    assert limit < attempt.taken <= limit + 65536


def test_the_largest_possible_result_fits() -> None:
    from csci.model import Outcome
    from csci.runtime.abi import MAX_OUTPUT_FILES, MAX_OUTPUT_NAME

    names = [f"out/{index:0{MAX_OUTPUT_NAME}d}"[: MAX_OUTPUT_NAME + 4] for index in range(MAX_OUTPUT_FILES)]
    segments = ["/".join([name[start : start + 200] for start in range(0, len(name), 200)]) for name in names]
    outputs = {name[: MAX_OUTPUT_NAME + 4]: DIGEST for name in segments} | {"stdout": DIGEST, "stderr": DIGEST}
    outcome = Outcome(status="ok", reason="exit", exit_code=0, fuel=10**15, outputs=outputs)
    assert len(outcome.to_canonical()) + 4096 < app.RESULT_BODY


def test_strangers_cannot_fill_the_memory_together(wire: Wire, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each of them may send a long result, and could stop just before the end. A few at a time have to be enough."""
    monkeypatch.setattr(app, "MAX_LARGE_BODIES", 3)
    path, never, some = f"/v1/leases/{LEASE}/result", threading.Event(), b"x" * (app.SMALL_BODY + 1)
    strangers = [Identity.generate() for _ in range(4)]
    attempts = [wire.begin("POST", path, [some, never], wire.headers(who, "POST", path)) for who in strangers[:3]]
    eventually(lambda: all(attempt.taken for attempt in attempts))
    time.sleep(0.05)
    answer = wire.begin("POST", path, [some, never], wire.headers(strangers[3], "POST", path)).answer()
    assert (answer.status, answer.error) == (429, "the hub is busy with other large requests")
    alice = wire.world.join("alice")
    assert wire.signed(alice, "POST", "/v1/leases", ask_for_work()).status == 200, "ordinary requests are not affected"
    never.set()
    assert {attempt.answer().status for attempt in attempts} == {401}
    assert wire.ask("POST", path, some, wire.headers(alice, "POST", path)).status == 401, "and there is room again"


def test_hanging_up_in_the_middle_changes_nothing(wire: Wire) -> None:
    alice, body = wire.world.join("alice"), ask_for_work()
    wire.world.submit(simple_graph())
    attempt = wire.begin("POST", "/v1/leases", [body[:10]], wire.headers(alice, "POST", "/v1/leases", body), cut=True)
    attempt.answer()
    assert wire.world.one("SELECT count(*) FROM leases") == 0


def test_a_silent_caller_is_not_waited_for_forever(wire: Wire, monkeypatch: pytest.MonkeyPatch) -> None:
    """A laptop that goes to sleep while sending never closes its connection."""
    monkeypatch.setattr(app, "BODY_IDLE_SECONDS", 0.05)
    alice, body, morning = wire.world.join("alice"), ask_for_work(), threading.Event()
    headers = wire.headers(alice, "POST", "/v1/leases", body)
    attempt = wire.begin("POST", "/v1/leases", [body[:10], morning, body[10:]], headers)
    answer = attempt.answer()
    morning.set()
    assert (answer.status, answer.error) == (408, "the request stopped in the middle")
    assert wire.is_authentic(answer, "POST", "/v1/leases", headers)


# --- what the hub makes of it ---------------------------------------------------------------------------

NONSENSE = {
    "nothing": b"",
    "not JSON": b"slots=1&memory_bytes=5",
    "HTML": b"<html><script>alert(1)</script>",
    "not UTF-8": b'{"slots": "\xff\xfe"}',
    "another type": b"[]",
    "a string": b'"slots"',
    "null": b"null",
    "a float": b'{"memory_bytes":1,"runtime":"x","slots":1.0}',
    "an exponent": b'{"memory_bytes":1,"runtime":"x","slots":1e0}',
    "not a number": b'{"memory_bytes":NaN,"runtime":"x","slots":1}',
    "infinity": b'{"memory_bytes":Infinity,"runtime":"x","slots":1}',
    "a duplicate key": b'{"memory_bytes":1,"runtime":"x","slots":1,"slots":2}',
    "a missing key": b'{"memory_bytes":1,"runtime":"x"}',
    "an unknown key": b'{"memory_bytes":1,"runtime":"x","slots":1,"admin":true}',
    "an unknown key that is no text": b'{"memory_bytes":1,"runtime":"x","slots":1,"\\ud800":true}',
    "a lone surrogate": b'{"memory_bytes":1,"runtime":"\\ud800","slots":1}',
    "a truth value for a number": b'{"memory_bytes":1,"runtime":"x","slots":true}',
    "text for a number": b'{"memory_bytes":1,"runtime":"x","slots":"1"}',
    "too much": b'{"memory_bytes":1,"runtime":"x","slots":257}',
    "nothing asked": b'{"memory_bytes":1,"runtime":"x","slots":0}',
    "a negative number": b'{"memory_bytes":-1,"runtime":"x","slots":1}',
    "a huge number": b'{"memory_bytes":1,"runtime":"x","slots":' + b"9" * 5000 + b"}",
    "deep lists": b"[" * 30_000,
    "deep objects": b'{"a":' * 10_000 + b"1" + b"}" * 10_000,
    "a long text": b'{"memory_bytes":1,"runtime":"' + b"x" * 60_000 + b'","slots":1}',
}


@pytest.mark.parametrize("body", NONSENSE.values(), ids=NONSENSE.keys())
def test_nonsense_is_refused_politely(wire: Wire, body: bytes) -> None:
    answer = wire.signed(wire.world.join("alice"), "POST", "/v1/leases", body)
    assert answer.status == 400, answer
    assert answer.headers["content-type"] == "application/json"
    assert_discreet(wire, answer.error)


def assert_discreet(wire: Wire, message: str) -> None:
    """Errors are for the caller. How this hub is built and where it lives is none of the caller's business."""
    assert 0 < len(message) <= 2000
    for giveaway in ("Traceback", 'File "', ".py", "pydantic", "sqlite", str(wire.world.root), str(Path.home())):
        assert giveaway not in message


def test_a_bug_is_logged_and_not_shown(
    wire: Wire, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError(f"cannot open {wire.world.root}/hub.pem")

    monkeypatch.setattr(wire.world.hub, "lease", broken)
    monkeypatch.setattr(wire.world.hub.log, "publish", broken)
    alice = wire.world.join("alice")
    answer = wire.signed(alice, "POST", "/v1/leases", ask_for_work())
    assert (answer.status, answer.json) == (500, {"error": "internal error"})
    headers = {H_NONCE: new_nonce()}
    answer = wire.ask("GET", "/v1/log/checkpoint", headers=headers)
    assert (answer.status, answer.json) == (500, {"error": "internal error"})
    assert wire.is_authentic(answer, "GET", "/v1/log/checkpoint", headers)
    assert [record.name for record in caplog.records] == ["csci.http"] * 2
    assert "hub.pem" in caplog.text


@pytest.mark.parametrize("content_type", ["text/html", "application/x-www-form-urlencoded", "", "a" * 1000])
def test_content_types_do_not_matter(wire: Wire, content_type: str) -> None:
    alice, body = wire.world.join("alice"), ask_for_work()
    headers = wire.headers(alice, "POST", "/v1/leases", body)
    assert wire.ask("POST", "/v1/leases", body, {**headers, "Content-Type": content_type}).status == 200


# --- the answers ----------------------------------------------------------------------------------------


def test_every_answer_is_signed_whatever_it_says(wire: Wire) -> None:
    alice = wire.world.join("alice")
    seen = set()
    for method, path in [
        ("GET", "/v1/hub"),
        ("GET", "/v1/stats"),
        ("GET", "/v1/log/checkpoint"),
        ("GET", "/v1/log/leaves/0"),
        ("GET", "/v1/runs/none"),
        ("GET", "/v1/workers/none"),
        ("GET", "/v1/log/entries/x"),
        ("GET", "/v1/log/entries/7"),
        ("GET", "/v1/log/consistency/9/3"),
        ("GET", "/v1/log/inclusion/0/0"),
        ("GET", "/v1/blobs/none"),
        ("GET", f"/v1/blobs/{DIGEST}"),
        ("GET", "/nowhere"),
        ("GET", "/v1/leases"),
        ("DELETE", "/v1/hub"),
        ("OPTIONS", "/v1/leases"),
        ("BREW", "/v1/hub"),
        ("GET", "/healthz"),
        ("GET", "/static/nothing"),
    ]:
        headers = {H_NONCE: new_nonce()}
        answer = wire.ask(method, path, headers=headers)
        assert wire.is_authentic(answer, method, path, headers), (method, path, answer)
        assert answer.headers["x-content-type-options"] == "nosniff"
        seen.add(answer.status)
    for method, path in EVERY_CHANGE:
        seen.add(wire.signed(alice, method, path).status)
        seen.add(wire.signed(wire.world.scientist, method, path).status)
    assert seen == {200, 400, 401, 403, 404, 405}


def test_an_answer_answers_one_question_only(wire: Wire) -> None:
    alice, mallory = wire.world.join("alice"), wire.world.join("mallory")
    path = f"/v1/leases/{LEASE}/heartbeat"
    headers = wire.headers(alice, "POST", path)
    answer = wire.ask("POST", path, b"{}", headers)
    signature, hub = answer.headers[H_HUB_SIGNATURE], wire.world.hub.id
    asked = Question("POST", path, headers[H_NONCE], alice.id)

    def holds(question: Question, status: int = answer.status, body: bytes = answer.body, by: str = hub) -> bool:
        return verify_response(by, question, status, body, signature)

    assert holds(asked)
    assert not holds(Question("PUT", path, asked.nonce, alice.id))
    assert not holds(Question("POST", "/v1/leases/1/heartbeat", asked.nonce, alice.id))
    assert not holds(Question("POST", path, new_nonce(), alice.id))
    assert not holds(Question("POST", path, asked.nonce, mallory.id))
    assert not holds(Question("POST", path, asked.nonce))
    assert not holds(asked, status=410)
    assert not holds(asked, body=b'{"error":"no such run"}')
    assert not holds(asked, by=Identity.generate().id)


@pytest.mark.parametrize("nonce", ["", "x", "0" * 31, "0" * 33, "G" * 32, "0" * 31 + "\n"])
def test_the_hub_signs_nothing_for_an_odd_nonce(wire: Wire, nonce: str) -> None:
    assert H_HUB_SIGNATURE not in wire.ask("GET", "/v1/hub", headers={H_NONCE: nonce}).headers


def test_an_attestation_cannot_be_passed_off_as_a_request(wire: Wire, world: World) -> None:
    """Everything signed says what kind of thing it is, so no signature works in another place."""
    alice = world.join("alice")
    world.submit(simple_graph())
    (grant,) = world.lease(alice)
    vote = world.ballot(alice, grant, world.truth(grant.unit)[0]).vote
    headers = wire.headers(alice, "POST", "/v1/leases")
    assert wire.ask("POST", "/v1/leases", b"{}", {**headers, H_SIGNATURE: vote.signature}).status == 401
