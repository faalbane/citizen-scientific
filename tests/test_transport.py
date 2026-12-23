from __future__ import annotations

from dataclasses import replace

import pytest

from csci.identity import Identity
from csci.transport import (
    H_SIGNATURE,
    AuthError,
    Question,
    body_hash,
    new_nonce,
    sign_request,
    sign_response,
    verify_request,
    verify_response,
)

HUB, OTHER_HUB, ALICE = (Identity.from_seed(bytes([n]) * 32) for n in range(1, 4))
NOW = 1_800_000_000


def signed(path: str = "/v1/leases", body: bytes = b"{}", timestamp: int = NOW) -> dict[str, str]:
    return sign_request(ALICE, HUB.id, "POST", path, body_hash(body), timestamp, new_nonce())


def test_round_trip() -> None:
    headers = signed()
    request = verify_request(headers, HUB.id, "POST", "/v1/leases", NOW + 10)
    assert (request.identity, request.body_sha256) == (ALICE.id, body_hash(b"{}"))
    assert request.nonce_expires_at > NOW + 300, "the nonce must outlive the request's validity"


@pytest.mark.parametrize(
    ("hub", "method", "path", "now"),
    [
        (OTHER_HUB.id, "POST", "/v1/leases", NOW),
        (HUB.id, "PUT", "/v1/leases", NOW),
        (HUB.id, "POST", "/v1/runs", NOW),
        (HUB.id, "POST", "/v1/leases", NOW + 301),
        (HUB.id, "POST", "/v1/leases", NOW - 301),
    ],
)
def test_requests_cannot_be_redirected_or_replayed_late(hub: str, method: str, path: str, now: int) -> None:
    with pytest.raises(AuthError):
        verify_request(signed(), hub, method, path, now)


@pytest.mark.parametrize(
    "name", ["Csci-Identity", "Csci-Timestamp", "Csci-Nonce", "Csci-Body-Sha256", "Csci-Signature"]
)
@pytest.mark.parametrize("value", ["", "x", "0" * 64, "ed25519:" + "0" * 64, "-1", str(10**30), "é"])
def test_tampered_headers(name: str, value: str) -> None:
    with pytest.raises(AuthError):
        verify_request({**signed(), name: value}, HUB.id, "POST", "/v1/leases", NOW)


@pytest.mark.parametrize(
    "path",
    [
        "/v1/leases/../runs/x/cancel",
        "/v1/leases?x=1",
        "/v1/leases/%2e%2e",
        "/v1//x",
        "/v2/x",
        "/v1/",
        "/v1/x\n",
        "x",
        "/v1/x#y",
    ],
)
def test_harness_refuses_to_sign_ambiguous_paths(path: str) -> None:
    with pytest.raises(ValueError, match="refusing to sign"):
        signed(path)
    with pytest.raises(AuthError):
        verify_request(signed(), HUB.id, "POST", path, NOW)


def test_responses_are_bound_to_hub_question_status_and_body() -> None:
    asked = Question("POST", "/v1/leases", new_nonce(), ALICE.id)
    signature = sign_response(HUB, asked, 200, b"work")
    assert verify_response(HUB.id, asked, 200, b"work", signature)
    assert not verify_response(OTHER_HUB.id, asked, 200, b"work", signature)
    for change in ({"method": "PUT"}, {"path": "/v1/runs"}, {"nonce": new_nonce()}, {"identity": ""}):
        assert not verify_response(HUB.id, replace(asked, **change), 200, b"work", signature), change
    assert not verify_response(HUB.id, asked, 410, b"work", signature)
    assert not verify_response(HUB.id, asked, 200, b"other work", signature)
    assert not verify_response(HUB.id, asked, 200, b"work", "")


def test_a_request_signature_is_not_a_response_signature() -> None:
    asked = Question("POST", "/v1/leases", "0" * 32, ALICE.id)
    assert not verify_response(ALICE.id, asked, 200, b"", signed()[H_SIGNATURE])
