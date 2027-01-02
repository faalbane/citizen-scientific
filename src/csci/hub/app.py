"""The hub's HTTP interface.

Four rules shape this file. Requests that change anything are authenticated from their headers before their body is read.
Every answer of the API to a request that carries a nonce is signed by the hub, except for blobs, whose name is their hash.
Nothing a volunteer uploaded is ever served in a form a browser would execute. And no public answer, down to its headers,
depends on what volunteers returned for an undecided task: whoever could find that out would not have to compute it.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
import sqlite3
import threading
import time
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import aclosing, asynccontextmanager
from functools import partial
from importlib import resources
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Any, Final, TypeVar

import anyio
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect, Request
from starlette.responses import FileResponse, Response
from starlette.routing import Route

from csci.blobs import BlobMismatch, BlobTooLarge
from csci.canonical import CanonicalError, canonical_json, is_digest, parse_json
from csci.hub import queries
from csci.hub.core import Conflict, Hub, HubError, Missing, NotFound, TooMany
from csci.identity import is_identity
from csci.model import Model
from csci.protocol import LeaseRequest, RegisterRequest, ReleaseRequest, SubmitReply, SubmitRequest, VoteRequest
from csci.transport import (
    H_HUB_SIGNATURE,
    H_IDENTITY,
    H_NONCE,
    AuthError,
    Question,
    SignedRequest,
    is_nonce,
    sign_response,
    verify_request,
)

log = logging.getLogger("csci.http")

SMALL_BODY: Final = 64 * 2**10
RESULT_BODY: Final = 2 * 2**20  # an outcome that lists as many outputs, with names as long, as a kernel can produce
MANIFEST_BODY: Final = 64 * 2**20
MAX_LARGE_BODIES: Final = 32  # requests beyond SMALL_BODY that are held in memory at the same time
MAX_LITTER_BYTES: Final = 256 * 2**20
BODY_IDLE_SECONDS: Final = 60.0
DISK_CHECK_BYTES: Final = 16 * 2**20
THREADS: Final = 32  # for volunteers and scientists
VISITOR_THREADS: Final = 8  # for everybody who only reads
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
    "Content-Disposition": "attachment",  # without a file name, so that a page linking here can suggest a readable one
    "Cache-Control": "public, max-age=31536000, immutable",
    "Access-Control-Allow-Origin": "*",
    # The real date would change whenever a volunteer uploads the same bytes again, as part of a result nobody may know yet.
    "Last-Modified": "Thu, 01 Jan 1970 00:00:00 GMT",
}
# Where a proxy finds the files of this hub, if it sends them itself: see proxy_sends_files in csci.hub.config.
_FILES: Final = "/csci-files/"
_STATIC: Final = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "favicon.svg": "image/svg+xml",
}

T = TypeVar("T")
Payload = Model | dict[str, Any] | str | bytes | None
Endpoint = Callable[[Request], Awaitable[Response]]


class Stalled(HubError):
    """The caller stopped sending in the middle of a request."""

    status = 408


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
        # Two groups of threads, so that visitors who all want to see everything at once cannot keep volunteers from handing
        # in their results. The framework has only one group.
        self._threads = ThreadPoolExecutor(THREADS, thread_name_prefix="csci-request")
        self._visitors = ThreadPoolExecutor(VISITOR_THREADS, thread_name_prefix="csci-visitor")
        self._uploading: dict[tuple[str, str], tuple[anyio.Lock, anyio.CancelScope]] = {}
        self._large_bodies = 0

    def close(self) -> None:
        """Let the threads go once they have finished what they are doing."""
        for threads in (self._threads, self._visitors):
            threads.shutdown(wait=False)

    # --- plumbing --------------------------------------------------------------------------------------

    async def run(self, function: Callable[..., T], *args: object, **kwargs: object) -> T:
        """Call something that may block. It always runs to its end, even if the caller hangs up meanwhile."""
        return await self._run_in(self._threads, partial(function, *args, **kwargs))

    @staticmethod
    async def _run_in(threads: ThreadPoolExecutor, call: Callable[[], T]) -> T:
        with anyio.CancelScope(shield=True):
            result = await asyncio.get_running_loop().run_in_executor(threads, call)
        return result

    def address(self, request: Request) -> str:
        """The caller's address, looking through proxies only if the operator listed them."""
        current = _peer(request)
        trusted = self.hub.config.proxy_networks
        hops = [hop.strip() for hop in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if hop.strip()]
        # Walk from our side outwards. The first hop that is not one of our proxies is the caller; anything further left is
        # only what the caller claims. Whoever stands behind something unreadable counts as the proxy that wrote it.
        while current is not None and hops and any(current in network for network in trusted):
            if (hop := _ip(hops.pop())) is None:
                break
            current = hop
        return str(current or "")

    def reply(
        self, request: Request, status: int, payload: Payload, headers: Mapping[str, str] | None = None
    ) -> Response:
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
            question = Question(request.method, request.scope["path"], nonce, request.headers.get(H_IDENTITY, ""))
            response.headers[H_HUB_SIGNATURE] = sign_response(self.hub.identity, question, status, body)
        return response

    def failure(self, request: Request, exc: Exception) -> Response:
        status, message, headers = 500, "internal error", None
        if isinstance(exc, HubError):
            status, message = exc.status, str(exc)
        elif isinstance(exc, AuthError):
            status, message = 401, str(exc)
        elif isinstance(exc, BlobTooLarge):
            status, message = 413, str(exc)
        elif isinstance(exc, HTTPException):
            status, message, headers = exc.status_code, exc.detail, exc.headers
        else:
            log.error("unexpected error in %s %r", request.method, request.scope["path"], exc_info=exc)
        return self.reply(request, status, {"error": message[:2000]}, headers)

    def public(self, handler: Callable[..., Payload]) -> Endpoint:
        """A read anybody may make."""

        async def endpoint(request: Request) -> Response:
            try:
                payload = await self._run_in(self._visitors, partial(handler, **request.path_params))
                return self.reply(request, 200, payload)
            except Exception as exc:
                return self.failure(request, exc)

        return endpoint

    def authenticate(self, request: Request) -> tuple[SignedRequest, str]:
        network = self.hub.network_of(self.address(request))
        if not self._limiter.allow(network):
            raise TooMany("too many requests from your network; slow down")
        # The path that was routed. The framework's request.url is put together from the Host header, which is not signed.
        path = request.scope["path"]
        signed = verify_request(request.headers, self.hub.id, request.method, path, self.hub.now())
        try:
            self.hub.remember_nonce(signed.identity, signed.nonce, signed.nonce_expires_at)
        except Conflict as exc:
            # Proxies repeat requests when a connection breaks. The caller is told to sign again, not that it was refused.
            raise AuthError(str(exc)) from exc
        return signed, network

    async def arriving(self, request: Request) -> AsyncGenerator[bytes]:
        """A request's body, piece by piece. A laptop that falls asleep in the middle of an upload never says goodbye."""
        async with aclosing(request.stream()) as stream:
            while True:
                try:
                    with anyio.fail_after(BODY_IDLE_SECONDS):
                        chunk = await anext(stream)
                except StopAsyncIteration:
                    return
                except TimeoutError:
                    raise Stalled("the request stopped in the middle") from None
                yield chunk

    async def body(self, request: Request, signed: SignedRequest, limit: int) -> bytes:
        chunks, size, is_large, hasher = [], 0, False, hashlib.sha256()
        try:
            async with aclosing(self.arriving(request)) as arriving:
                async for chunk in arriving:
                    size += len(chunk)
                    if size > limit:
                        raise BlobTooLarge(f"request body is larger than {limit} bytes")
                    if size > SMALL_BODY and not is_large:
                        # Anybody can make a key. Thousands of half-sent results would otherwise fill the memory.
                        if self._large_bodies >= MAX_LARGE_BODIES:
                            raise TooMany("the hub is busy with other large requests")
                        is_large = True
                        self._large_bodies += 1
                    hasher.update(chunk)
                    chunks.append(chunk)
        finally:
            self._large_bodies -= is_large
        if hasher.hexdigest() != signed.body_sha256:
            raise AuthError("the body does not match the signed request")
        return b"".join(chunks)

    def signed(
        self,
        handler: Callable[..., Payload],
        message: type[Model] | None = None,
        *,
        limit: int = SMALL_BODY,
        permit: Callable[[str], None] | None = None,
    ) -> Endpoint:
        """A request made by the holder of a key: ``handler(identity, network, message, **path_params)``.

        ``permit`` can turn the caller away before this process spends memory on the body.
        """

        def answer(identity: str, network: str, body: bytes, **path_params: str) -> Payload:
            return handler(identity, network, None if message is None else _parse(message, body), **path_params)

        async def endpoint(request: Request) -> Response:
            try:
                signed, network = await self.run(self.authenticate, request)
                if permit is not None:
                    await self.run(permit, signed.identity)
                body = await self.body(request, signed, limit)
                payload = await self.run(answer, signed.identity, network, body, **request.path_params)
                return self.reply(request, 200, payload)
            except ClientDisconnect:
                return Response(status_code=499)
            except Exception as exc:
                return self.failure(request, exc)

        return endpoint

    # --- uploads ---------------------------------------------------------------------------------------

    def upload(self, allowance: Callable[..., int], done: Callable[..., None]) -> Endpoint:
        """Stream a blob to disk. ``allowance`` decides from the headers alone how much this caller may send."""

        async def endpoint(request: Request) -> Response:
            try:
                digest = _digest(request.path_params.pop("digest"))
                signed, _ = await self.run(self.authenticate, request)
                if "sha256:" + signed.body_sha256 != digest:
                    raise AuthError("the signed body hash is not the digest being uploaded")
                about = {"identity": signed.identity, "digest": digest, **request.path_params}
                receiving = partial(self.receive, request, digest, partial(allowance, **about), partial(done, **about))
                lease = request.path_params.get("lease")
                await (receiving() if lease is None else self.latest((signed.identity, lease), receiving))
                # Deliberately the same answer whether or not somebody else already uploaded these bytes.
                return self.reply(request, 200, {})
            except ClientDisconnect:
                return Response(status_code=499)
            except Exception as exc:
                return self.failure(request, exc)

        return endpoint

    async def receive(
        self, request: Request, digest: str, allowance: Callable[[], int], done: Callable[..., None]
    ) -> None:
        """Store the request's body as the blob ``digest``."""
        limit = await self.run(allowance)
        announced = request.headers.get("content-length", "")
        if announced.isdecimal() and int(announced) > limit:
            raise BlobTooLarge(f"blob is larger than {limit} bytes")
        checked = 0
        with self.hub.blobs.writer(digest, limit) as writer:
            async with aclosing(self.arriving(request)) as arriving:
                async for chunk in arriving:
                    writer.write(chunk)
                    if writer.size - checked >= DISK_CHECK_BYTES:  # many uploads together could still fill the disk
                        checked = writer.size
                        self.hub.check_disk()

            def finish() -> None:  # in one go, so that nothing gets on the disk without being counted
                writer.commit()
                done(size=writer.size)

            try:
                await self.run(finish)
            except BlobMismatch as exc:
                raise AuthError("the body does not match the signed request") from exc

    async def latest(self, task: tuple[str, str], receiving: Callable[[], Awaitable[None]]) -> None:
        """One upload at a time for each task, and the latest one wins.

        An upload's allowance is what the ones before it left over, so it must not begin before they have ended. Turning it
        away instead would lock out a volunteer whose first connection died unnoticed.
        """
        with anyio.CancelScope() as scope:
            turn, earlier = self._uploading.get(task, (anyio.Lock(), None))
            self._uploading[task] = turn, scope
            if earlier is not None:
                earlier.cancel()
            try:
                async with turn:  # a cancelled upload may still be writing to the disk
                    await receiving()
                return
            finally:
                if not turn.locked():
                    self._uploading.pop(task, None)
        raise Conflict("another upload for the same task took over")

    # --- volunteers ------------------------------------------------------------------------------------

    def register(self, identity: str, network: str, message: RegisterRequest) -> Payload:
        self.hub.register(identity, message, network)
        return queries.worker(self.hub, identity)

    def lease(self, identity: str, network: str, message: LeaseRequest) -> Payload:
        return self.hub.lease(identity, message, network)

    def heartbeat(self, identity: str, _network: str, _message: None, lease: str) -> Payload:
        self.hub.heartbeat(identity, _lease_id(lease))
        return None

    def release(self, identity: str, _network: str, message: ReleaseRequest, lease: str) -> Payload:
        self.hub.release(identity, _lease_id(lease), message)
        return None

    def result(self, identity: str, _network: str, message: VoteRequest, lease: str) -> Payload:
        self.hub.vote(identity, _lease_id(lease), message)
        return None

    def output_allowance(self, *, identity: str, digest: str, lease: str) -> int:
        """What is left of the lease's allowance, unless this volunteer keeps uploading without ever handing in a result.

        A task that is given back can be taken again, with a new allowance. Whoever does that in a loop would fill the disk.
        """
        allowance = self.hub.upload_allowance(identity, _lease_id(lease), digest)
        with self.hub.db.read() as tx:
            litter = tx.execute(
                "SELECT coalesce(sum(u.size), 0) FROM uploads u WHERE u.worker = ? AND NOT EXISTS "
                "(SELECT 1 FROM leases l WHERE l.id = u.lease AND l.state IN ('active', 'voted')) "
                "AND NOT EXISTS (SELECT 1 FROM public_blobs p WHERE p.digest = u.digest)",
                (identity,),
            ).fetchone()[0]
        if litter > max(MAX_LITTER_BYTES, 2 * allowance):
            raise TooMany("too much was uploaded with your key and never handed in; please try again tomorrow")
        return allowance

    def output_done(self, *, identity: str, digest: str, size: int, lease: str) -> None:
        self.hub.uploaded(identity, lease, digest, size)

    # --- scientists ------------------------------------------------------------------------------------

    def blob_allowance(self, *, identity: str, digest: str) -> int:
        self.hub.check_submitter(identity)
        self.hub.check_disk()
        return self.hub.config.max_blob_bytes

    def blob_done(self, *, identity: str, digest: str, size: int) -> None:
        # Becomes public when a run refers to it, and is deleted after a day otherwise.
        self.hub.supplied(identity, digest)

    def submit(self, identity: str, _network: str, message: SubmitRequest) -> Payload:
        return SubmitReply(run=self.hub.submit(identity, message.manifest, message.signature))

    def cancel(self, identity: str, _network: str, _message: None, run: str) -> Payload:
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

    def _logged(self, tx: sqlite3.Connection, size: str) -> int:
        """A size that the log has or once had."""
        wanted, present = _number(size), self.hub.log.size(tx)
        if wanted > present:
            raise HubError(f"the log has only {present} entries")
        return wanted

    def leaves(self, size: str) -> Payload:
        with self.hub.db.read() as tx:
            return self.hub.log.leaf_hashes(tx, self._logged(tx, size))

    def retracted(self, size: str) -> Payload:
        """The retractions among the first ``size`` entries, matching the checkpoint of that size."""
        with self.hub.db.read() as tx:
            rows = tx.execute(
                "SELECT entry FROM log WHERE kind = 'retract' AND idx < ? ORDER BY idx", (self._logged(tx, size),)
            )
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
            if digest not in self.hub.blobs:
                log.error("the public file %s is missing from the disk; restore it from a backup", digest)
                raise Missing("this file is missing from the hub's disk")
        except Exception as exc:
            return self.failure(request, exc)
        file, headers = self.hub.blobs.path(digest), {**_BLOB_HEADERS, "ETag": f'"{digest}"'}
        if self._proxy_sends_files(request):
            headers["X-Accel-Redirect"] = _FILES + file.relative_to(self.hub.blobs.root).as_posix()
            return Response(b"", 200, headers, "application/octet-stream")
        return FileResponse(file, headers=headers, media_type="application/octet-stream")

    def _proxy_sends_files(self, request: Request) -> bool:
        """Whether whoever asks is a proxy that only needs to know which file it is. Everybody else gets the file itself."""
        config, peer = self.hub.config, _peer(request)
        return (
            config.proxy_sends_files and peer is not None and any(peer in network for network in config.proxy_networks)
        )

    async def static(self, request: Request) -> Response:
        name = request.path_params.get("name", "index.html")
        if name not in _STATIC:
            return self.failure(request, NotFound("no such page"))
        data = resources.files("csci.hub").joinpath("static", name).read_bytes()
        return Response(data, 200, {**_PAGE_HEADERS, "Cache-Control": "no-cache"}, _STATIC[name])

    async def health(self, request: Request) -> Response:
        try:
            report = await self.run(self._health)
        except Exception as exc:
            return self.failure(request, exc)
        return self.reply(request, 200 if report["ok"] else 503, report)


def _parse(message: type[Model], body: bytes) -> Model:
    try:
        return message.from_json(body)
    except ValidationError as exc:
        first = exc.errors(include_url=False, include_input=False)[0]
        where = ".".join(str(part) for part in first["loc"])
        raise HubError(f"{where}: {first['msg']}" if where else str(first["msg"])) from exc
    except CanonicalError as exc:
        raise HubError(str(exc)) from exc


def _peer(request: Request) -> IPv4Address | IPv6Address | None:
    """Who is at the other end of this connection: the caller, or a proxy."""
    return _ip(request.client.host) if request.client else None


def _ip(text: str) -> IPv4Address | IPv6Address | None:
    """An address in its plain form: a server that listens on IPv6 sees the caller 10.0.0.1 as ::ffff:10.0.0.1."""
    try:
        address = ip_address(text)
    except ValueError:
        return None
    return (address.ipv4_mapped or address) if isinstance(address, IPv6Address) else address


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

    def post(path: str, endpoint: Endpoint) -> Route:
        return Route(path, endpoint, methods=["POST"])

    async def not_found(request: Request, exc: Exception) -> Response:
        return api.failure(request, exc)

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        yield
        api.close()

    app = Starlette(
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
            post("/v1/workers", api.signed(api.register, RegisterRequest)),
            post("/v1/leases", api.signed(api.lease, LeaseRequest)),
            post("/v1/leases/{lease}/heartbeat", api.signed(api.heartbeat)),
            post("/v1/leases/{lease}/release", api.signed(api.release, ReleaseRequest)),
            post("/v1/leases/{lease}/result", api.signed(api.result, VoteRequest, limit=RESULT_BODY)),
            Route(
                "/v1/leases/{lease}/outputs/{digest}",
                api.upload(api.output_allowance, api.output_done),
                methods=["PUT"],
            ),
            post(
                "/v1/runs",
                api.signed(api.submit, SubmitRequest, limit=MANIFEST_BODY, permit=hub.check_submitter),
            ),
            post("/v1/runs/{run}/cancel", api.signed(api.cancel)),
        ],
        exception_handlers={HTTPException: not_found},
        lifespan=lifespan,
    )
    # A redirect would be unsigned, and would send people wherever the request's Host header says.
    app.router.redirect_slashes = False
    return app
