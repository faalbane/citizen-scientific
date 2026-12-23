"""The hub's HTTP interface.

Three rules shape this file. Requests that change anything are authenticated from their headers before their body is read.
Every answer to a request that carries a nonce is signed by the hub. Nothing a volunteer uploaded is ever served in a form
a browser would execute.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import threading
import time
from collections.abc import Awaitable, Callable
from importlib import resources
from ipaddress import ip_address
from typing import Any, Final

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect, Request
from starlette.responses import FileResponse, Response
from starlette.routing import Route

from csci.blobs import BlobError, BlobTooLarge
from csci.canonical import CanonicalError, canonical_json, is_digest, parse_json
from csci.hub import queries
from csci.hub.core import Hub, HubError, NotFound, TooMany
from csci.identity import is_identity
from csci.model import Model
from csci.protocol import LeaseRequest, RegisterRequest, ReleaseRequest, SubmitReply, SubmitRequest, VoteRequest
from csci.transport import H_HUB_SIGNATURE, H_NONCE, AuthError, SignedRequest, is_nonce, sign_response, verify_request

log = logging.getLogger("csci.http")

SMALL_BODY: Final = 4 * 2**20
MANIFEST_BODY: Final = 64 * 2**20
_LEASE_RE: Final = re.compile(r"\A[0-9a-f]{32}\Z")

_PAGE_HEADERS: Final = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_BLOB_HEADERS: Final = {
    # Blobs are other people's bytes. Never let a browser render them with this origin's authority.
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "public, max-age=31536000, immutable",
    "Access-Control-Allow-Origin": "*",
}
_STATIC: Final = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}

Payload = Model | dict[str, Any] | str | bytes | None
Endpoint = Callable[[Request], Awaitable[Response]]


class RateLimiter:
    """A token bucket per network. Keeps one careless client from crowding out everybody else."""

    def __init__(self, rate: float = 50, burst: float = 300) -> None:
        self._rate, self._burst = rate, burst
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > 100_000:
                self._buckets.clear()
            tokens, last = self._buckets.get(key, (self._burst, now))
            tokens = min(self._burst, tokens + (now - last) * self._rate)
            allowed = tokens >= 1
            self._buckets[key] = (tokens - 1 if allowed else tokens, now)
            return allowed


class Api:
    """Request handlers, bound to one hub."""

    def __init__(self, hub: Hub, health: Callable[[], dict[str, Any]]) -> None:
        self.hub = hub
        self._health = health
        self._limiter = RateLimiter()

    # --- plumbing --------------------------------------------------------------------------------------

    def address(self, request: Request) -> str:
        """The caller's address, looking through proxies only if the operator listed them."""
        peer = request.client.host if request.client else ""
        trusted = self.hub.config.proxy_networks
        if not trusted:
            return peer
        hops = [hop.strip() for hop in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if hop.strip()]
        current = peer
        # Walk from our side outwards. The first hop that is not one of our proxies is the caller; anything further left
        # is only what the caller claims.
        while hops:
            try:
                if not any(ip_address(current) in network for network in trusted):
                    break
            except ValueError:
                break
            current = hops.pop()
        return current

    def reply(self, request: Request, status: int, payload: Payload, headers: dict[str, str] | None = None) -> Response:
        media_type = "application/json"
        if isinstance(payload, str):
            body, media_type = payload.encode("utf-8"), "text/plain; charset=utf-8"
        elif isinstance(payload, bytes):
            body, media_type = payload, "application/octet-stream"
        else:
            body = canonical_json(payload.to_wire() if isinstance(payload, Model) else payload or {})
        response = Response(body, status, headers, media_type)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        if request.method == "GET":
            response.headers["Access-Control-Allow-Origin"] = "*"
        nonce = request.headers.get(H_NONCE, "")
        if is_nonce(nonce):
            response.headers[H_HUB_SIGNATURE] = sign_response(self.hub.identity, nonce, status, body)
        return response

    def failure(self, request: Request, exc: Exception) -> Response:
        status, message = 500, "internal error"
        if isinstance(exc, HubError):
            status, message = exc.status, str(exc)
        elif isinstance(exc, AuthError):
            status, message = 401, str(exc)
        elif isinstance(exc, ValidationError):
            first = exc.errors(include_url=False, include_input=False)[0]
            where = ".".join(str(part) for part in first["loc"])
            status, message = 400, f"{where}: {first['msg']}" if where else str(first["msg"])
        elif isinstance(exc, CanonicalError):
            status, message = 400, str(exc)
        elif isinstance(exc, BlobTooLarge):
            status, message = 413, str(exc)
        elif isinstance(exc, BlobError):
            status, message = 400, str(exc)
        elif isinstance(exc, HTTPException):
            status, message = exc.status_code, exc.detail
        else:
            log.exception("unexpected error in %s %s", request.method, request.url.path)
        return self.reply(request, status, {"error": message[:2000]})

    def public(self, handler: Callable[..., Payload]) -> Endpoint:
        """A read anybody may make."""

        async def endpoint(request: Request) -> Response:
            try:
                return self.reply(request, 200, await run_in_threadpool(handler, **request.path_params))
            except Exception as exc:
                return self.failure(request, exc)

        return endpoint

    def authenticate(self, request: Request) -> tuple[SignedRequest, str]:
        network = self.hub.network_of(self.address(request))
        if network and not self._limiter.allow(network):
            raise TooMany("too many requests from your network; slow down")
        path = request.url.path
        signed = verify_request(request.headers, self.hub.id, request.method, path, self.hub.now())
        self.hub.remember_nonce(signed.identity, signed.nonce, signed.nonce_expires_at)
        return signed, network

    async def body(self, request: Request, signed: SignedRequest, limit: int) -> bytes:
        chunks, size, hasher = [], 0, hashlib.sha256()
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise BlobTooLarge(f"request body is larger than {limit} bytes")
            hasher.update(chunk)
            chunks.append(chunk)
        if hasher.hexdigest() != signed.body_sha256:
            raise AuthError("the body does not match the signed request")
        return b"".join(chunks)

    def signed(self, handler: Callable[..., Payload], limit: int = SMALL_BODY) -> Endpoint:
        """A request made by the holder of a key. ``handler(identity, network, body, **path_params)``."""

        async def endpoint(request: Request) -> Response:
            try:
                signed, network = await run_in_threadpool(self.authenticate, request)
                body = await self.body(request, signed, limit)
                payload = await run_in_threadpool(handler, signed.identity, network, body, **request.path_params)
                return self.reply(request, 200, payload)
            except ClientDisconnect:
                return Response(status_code=499)
            except Exception as exc:
                return self.failure(request, exc)

        return endpoint

    def upload(self, allowance: Callable[..., int], done: Callable[..., None]) -> Endpoint:
        """Stream a blob to disk. ``allowance`` decides from the headers alone how much this caller may send."""

        async def endpoint(request: Request) -> Response:
            try:
                digest = _digest(request.path_params.pop("digest"))
                signed, _ = await run_in_threadpool(self.authenticate, request)
                if "sha256:" + signed.body_sha256 != digest:
                    raise AuthError("the signed body hash is not the digest being uploaded")
                limit = await run_in_threadpool(allowance, signed.identity, digest=digest, **request.path_params)
                with self.hub.blobs.writer(digest, limit) as writer:
                    async for chunk in request.stream():
                        writer.write(chunk)
                await run_in_threadpool(done, signed.identity, digest=digest, size=writer.size, **request.path_params)
                # Deliberately the same answer whether or not somebody else already uploaded these bytes.
                return self.reply(request, 200, {})
            except ClientDisconnect:
                return Response(status_code=499)
            except Exception as exc:
                return self.failure(request, exc)

        return endpoint

    # --- volunteers ------------------------------------------------------------------------------------

    def register(self, identity: str, network: str, body: bytes) -> Payload:
        self.hub.register(identity, RegisterRequest.from_json(body), network)
        return queries.worker(self.hub, identity)

    def lease(self, identity: str, network: str, body: bytes) -> Payload:
        return self.hub.lease(identity, LeaseRequest.from_json(body), network)

    def heartbeat(self, identity: str, _network: str, _body: bytes, lease: str) -> Payload:
        self.hub.heartbeat(identity, _lease_id(lease))
        return None

    def release(self, identity: str, _network: str, body: bytes, lease: str) -> Payload:
        self.hub.release(identity, _lease_id(lease), ReleaseRequest.from_json(body))
        return None

    def result(self, identity: str, _network: str, body: bytes, lease: str) -> Payload:
        self.hub.vote(identity, _lease_id(lease), VoteRequest.from_json(body))
        return None

    def output_allowance(self, identity: str, *, digest: str, lease: str) -> int:
        return self.hub.upload_allowance(identity, _lease_id(lease), digest)

    def output_done(self, _identity: str, *, digest: str, size: int, lease: str) -> None:
        self.hub.uploaded(lease, digest, size)

    # --- scientists ------------------------------------------------------------------------------------

    def blob_allowance(self, identity: str, *, digest: str) -> int:
        self.hub.check_submitter(identity)
        return self.hub.config.max_blob_bytes

    def blob_done(self, _identity: str, *, digest: str, size: int) -> None:
        pass  # becomes public when a run refers to it, and is deleted after a day otherwise

    def submit(self, identity: str, _network: str, body: bytes) -> Payload:
        self.hub.check_submitter(identity)
        request = SubmitRequest.from_json(body)
        return SubmitReply(run=self.hub.submit(identity, request.manifest, request.signature))

    def cancel(self, identity: str, _network: str, _body: bytes, run: str) -> Payload:
        self.hub.cancel(run, identity)
        return None

    # --- the log ---------------------------------------------------------------------------------------

    def checkpoint(self) -> Payload:
        return self.hub.log.publish()

    def entry(self, index: str) -> Payload:
        with self.hub.db.read() as tx:
            entry = self.hub.log.entry(tx, _number(index))
        if entry is None:
            raise NotFound("no such log entry")
        return entry

    def leaves(self, size: str) -> Payload:
        with self.hub.db.read() as tx:
            return self.hub.log.leaf_hashes(tx, _number(size))

    def retracted(self, size: str) -> Payload:
        """The retractions among the first ``size`` entries, matching the checkpoint of that size."""
        with self.hub.db.read() as tx:
            rows = tx.execute("SELECT entry FROM log WHERE kind = 'retract' AND idx < ? ORDER BY idx", (_number(size),))
            return {"retracted": sorted(parse_json(row["entry"])["index"] for row in rows)}

    def inclusion(self, index: str, size: str) -> Payload:
        return self._proof(lambda tx: self.hub.log.inclusion_proof(tx, _number(index), _number(size)))

    def consistency(self, first: str, second: str) -> Payload:
        return self._proof(lambda tx: self.hub.log.consistency_proof(tx, _number(first), _number(second)))

    def _proof(self, make: Callable[[Any], list[bytes]]) -> Payload:
        try:
            with self.hub.db.read() as tx:
                return {"proof": [base64.b64encode(item).decode("ascii") for item in make(tx)]}
        except ValueError as exc:
            raise HubError(str(exc)) from exc

    # --- files -----------------------------------------------------------------------------------------

    async def blob(self, request: Request) -> Response:
        try:
            digest = _digest(request.path_params["digest"])
            with self.hub.db.read() as tx:
                known = tx.execute("SELECT 1 FROM public_blobs WHERE digest = ?", (digest,)).fetchone()
            if known is None:
                # The same answer for "never heard of it" and "somebody's undecided result".
                raise NotFound("no such public blob")
        except Exception as exc:
            return self.failure(request, exc)
        return FileResponse(
            self.hub.blobs.path(digest),
            headers=_BLOB_HEADERS,
            media_type="application/octet-stream",
            filename=digest.removeprefix("sha256:"),
        )

    async def static(self, request: Request) -> Response:
        name = request.path_params.get("name", "index.html")
        if name not in _STATIC:
            return self.failure(request, NotFound("no such page"))
        data = resources.files("csci.hub").joinpath("static", name).read_bytes()
        return Response(data, 200, {**_PAGE_HEADERS, "Cache-Control": "no-cache"}, _STATIC[name])

    async def health(self, request: Request) -> Response:
        report = await run_in_threadpool(self._health)
        return self.reply(request, 200 if report["ok"] else 503, report)


def _digest(value: str) -> str:
    if not is_digest(value):
        raise HubError("malformed digest")
    return value


def _lease_id(value: str) -> str:
    if _LEASE_RE.match(value) is None:
        raise NotFound("no such lease")
    return value


def _number(value: str) -> int:
    if not value.isascii() or not value.isdigit() or len(value) > 15:
        raise HubError("expected a non-negative number")
    return int(value)


def create_app(hub: Hub, health: Callable[[], dict[str, Any]] = lambda: {"ok": True}) -> Starlette:
    """The ASGI application for ``hub``."""
    api = Api(hub, health)

    def worker(worker: str) -> Payload:
        if not is_identity(worker):
            raise NotFound("no such volunteer")
        return queries.worker(hub, worker)

    def get(path: str, handler: Callable[..., Payload]) -> Route:
        return Route(path, api.public(handler), methods=["GET"])

    def post(path: str, handler: Callable[..., Payload], limit: int = SMALL_BODY) -> Route:
        return Route(path, api.signed(handler, limit), methods=["POST"])

    async def not_found(request: Request, exc: Exception) -> Response:
        return api.failure(request, exc)

    return Starlette(
        routes=[
            Route("/", api.static, methods=["GET"]),
            Route("/static/{name}", api.static, methods=["GET"]),
            Route("/healthz", api.health, methods=["GET"]),
            get("/v1/hub", hub.info),
            get("/v1/stats", lambda: queries.stats(hub)),
            get("/v1/runs", lambda: queries.runs(hub)),
            get("/v1/runs/{run}", lambda run: queries.run(hub, run)),
            get("/v1/runs/{run}/nodes/{offset}", lambda run, offset: queries.nodes(hub, run, _number(offset))),
            get("/v1/runs/{run}/contributors", lambda run: queries.contributors(hub, run)),
            get("/v1/workers", lambda: queries.workers(hub)),
            get("/v1/workers/{worker}", worker),
            get("/v1/log/checkpoint", api.checkpoint),
            get("/v1/log/recent", lambda: queries.recent(hub)),
            get("/v1/log/entries/{index}", api.entry),
            get("/v1/log/leaves/{size}", api.leaves),
            get("/v1/log/retracted/{size}", api.retracted),
            get("/v1/log/inclusion/{index}/{size}", api.inclusion),
            get("/v1/log/consistency/{first}/{second}", api.consistency),
            Route("/v1/blobs/{digest}", api.blob, methods=["GET"]),
            Route("/v1/blobs/{digest}", api.upload(api.blob_allowance, api.blob_done), methods=["PUT"]),
            post("/v1/workers", api.register),
            post("/v1/leases", api.lease),
            post("/v1/leases/{lease}/heartbeat", api.heartbeat),
            post("/v1/leases/{lease}/release", api.release),
            post("/v1/leases/{lease}/result", api.result),
            Route(
                "/v1/leases/{lease}/outputs/{digest}",
                api.upload(api.output_allowance, api.output_done),
                methods=["PUT"],
            ),
            post("/v1/runs", api.submit, MANIFEST_BODY),
            post("/v1/runs/{run}/cancel", api.cancel),
        ],
        exception_handlers={HTTPException: not_found},
    )
