"""Signed HTTP requests and responses.

Requests are signed by the caller's key, so there are no passwords or tokens to leak. Responses are signed by the hub
together with the question they answer: pinning a hub's public key means nothing unless the server on the other end proves,
every time, that it holds the private one and that this is what it says to us, now. TLS is still recommended for privacy,
but authenticity does not depend on it.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from csci.identity import Identity, is_identity, verify_object

MAX_CLOCK_SKEW_SECONDS: Final = 300

H_IDENTITY: Final = "Csci-Identity"
H_TIMESTAMP: Final = "Csci-Timestamp"
H_NONCE: Final = "Csci-Nonce"
H_BODY: Final = "Csci-Body-Sha256"
H_SIGNATURE: Final = "Csci-Signature"
H_HUB_SIGNATURE: Final = "Csci-Hub-Signature"

# Nothing that could be normalised, escaped or re-interpreted between signing and routing: no dots, no percent signs, no
# query strings. A hub cannot smuggle "../runs/x/cancel" into a path that a harness will sign.
_PATH_RE: Final = re.compile(r"\A/v1(/[A-Za-z0-9:_-]+)+\Z")
_NONCE_RE: Final = re.compile(r"\A[0-9a-f]{32}\Z")
_HEX64_RE: Final = re.compile(r"\A[0-9a-f]{64}\Z")
_TIMESTAMP_RE: Final = re.compile(r"\A[1-9][0-9]{0,14}\Z")


class AuthError(Exception):
    """The request is not acceptably signed."""


def new_nonce() -> str:
    return secrets.token_hex(16)


def is_nonce(value: str) -> bool:
    return _NONCE_RE.match(value) is not None


def body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _request_object(
    hub: str, method: str, path: str, body_sha256: str, timestamp: int, nonce: str
) -> dict[str, object]:
    return {
        "hub": hub,
        "method": method,
        "path": path,
        "body_sha256": body_sha256,
        "timestamp": timestamp,
        "nonce": nonce,
    }


def sign_request(
    identity: Identity, hub: str, method: str, path: str, body_sha256: str, timestamp: int, nonce: str
) -> dict[str, str]:
    """Headers that authenticate one request to one hub."""
    if _PATH_RE.match(path) is None:
        raise ValueError(f"refusing to sign unusual path {path[:80]!r}")
    signature = identity.sign_object("request", _request_object(hub, method, path, body_sha256, timestamp, nonce))
    return {
        H_IDENTITY: identity.id,
        H_TIMESTAMP: str(timestamp),
        H_NONCE: nonce,
        H_BODY: body_sha256,
        H_SIGNATURE: signature,
    }


@dataclass(frozen=True)
class SignedRequest:
    """An authenticated request. The body must still be compared with ``body_sha256`` once it has been read."""

    identity: str
    nonce: str
    body_sha256: str
    nonce_expires_at: int  # the nonce must be remembered until then, or the request could be replayed


def verify_request(headers: Mapping[str, str], hub: str, method: str, path: str, now: float) -> SignedRequest:
    """Authenticate a request from its headers alone, before reading a body from a stranger."""
    identity, timestamp_text, nonce, body_sha256, signature = (
        headers.get(name, "") for name in (H_IDENTITY, H_TIMESTAMP, H_NONCE, H_BODY, H_SIGNATURE)
    )
    if not identity or not signature:
        raise AuthError("this request must be signed")
    if not is_identity(identity):
        raise AuthError("malformed or unusable identity")
    if not is_nonce(nonce) or _HEX64_RE.match(body_sha256) is None or _TIMESTAMP_RE.match(timestamp_text) is None:
        raise AuthError("malformed authentication headers")
    if _PATH_RE.match(path) is None:
        raise AuthError("this path cannot be signed")
    timestamp = int(timestamp_text)
    if abs(now - timestamp) > MAX_CLOCK_SKEW_SECONDS:
        raise AuthError("the request's timestamp is too far from the hub's clock")
    if not verify_object(
        identity, "request", _request_object(hub, method, path, body_sha256, timestamp, nonce), signature
    ):
        raise AuthError("the signature does not match the request")
    return SignedRequest(identity, nonce, body_sha256, timestamp + MAX_CLOCK_SKEW_SECONDS + 1)


@dataclass(frozen=True)
class Question:
    """What an answer is the answer to.

    A nonce alone does not say that. Somebody in between could put our nonce on a question of their own and hand us the
    hub's genuine, signed answer to it: "no such run" would pass for "no such lease", and any success at all for "your vote
    was counted".
    """

    method: str
    path: str
    nonce: str
    identity: str = ""  # who the caller claims to be, if anybody

    def answered(self, hub: str, status: int, body: bytes) -> dict[str, object]:
        """What the hub signs."""
        return {
            "hub": hub,
            "method": self.method,
            "path": self.path,
            "nonce": self.nonce,
            "identity": self.identity,
            "status": status,
            "body_sha256": body_hash(body),
        }


def sign_response(hub: Identity, question: Question, status: int, body: bytes) -> str:
    return hub.sign_object("response", question.answered(hub.id, status, body))


def verify_response(hub: str, question: Question, status: int, body: bytes, signature: str) -> bool:
    """Whether the holder of the hub's key gave exactly this answer to exactly this question."""
    return verify_object(hub, "response", question.answered(hub, status, body), signature)
