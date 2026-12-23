"""Talk to a hub: sign what we send, check who answers.

A hub's public key is pinned the first time a URL is used, like an SSH host key. From then on, any answer that is not signed
by that key over this very request is treated as a network problem and never as something the hub said.
"""

from __future__ import annotations

import base64
import contextlib
import json
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

import httpx
from pydantic import ValidationError

from csci import __version__
from csci.blobs import BlobStore, BlobTooLarge
from csci.canonical import CanonicalError, digest_bytes, digest_hex, parse_json
from csci.identity import Identity, short_id
from csci.model import Model
from csci.protocol import HubInfo
from csci.text import is_plain, made_plain
from csci.transport import H_HUB_SIGNATURE, H_NONCE, Question, body_hash, new_nonce, sign_request, verify_response

# Parsed, an answer can take thirty times its size. So a volunteer's computer accepts no more than an honest hub would send.
MAX_ANSWER_BYTES: Final = 256 * 2**20  # to somebody who asked for all of a large computation
MAX_WORK_BYTES: Final = 8 * 2**20  # tasks for a volunteer
MAX_SMALL_BYTES: Final = 2**20  # everything else, such as proofs
# How long an answer may take: this long, plus the time its size needs on a very slow line. The socket's own timeout starts
# anew with every byte, so on its own it would wait for years on somebody who sends one byte every twenty seconds.
PATIENCE_SECONDS: Final = 120.0
SLOWEST_BYTES_PER_SECOND: Final = 2000
# What a hub gets done, at least, before it has to begin answering a large request.
DIGESTED_BYTES_PER_SECOND: Final = 250_000
LONGEST_SILENCE_SECONDS: Final = 600.0
_CHUNK: Final = 1 << 18


class HubUnreachable(Exception):
    """No authentic answer. Worth trying again later."""


class HubRefused(Exception):
    """The hub itself declined the request."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class HubBusy(HubRefused, HubUnreachable):
    """The hub declined, but not for good: too many requests, no disk space, a bug. Worth trying again later."""


class HubGarbled(HubUnreachable, CanonicalError):
    """The hub signed something that is not JSON as we know it."""


class HubKeyChanged(Exception):
    """A different key answers at a URL we know."""


class InsecureHub(Exception):
    """The URL would expose the first contact with a hub to anybody on the network path."""


class _SignAgain(HubBusy):
    """The hub did not accept how the request was authenticated. It has done nothing yet."""


class KnownHubs:
    """Pinned hub keys, one per URL."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def _load(self) -> dict[str, str]:
        try:
            return {str(url): str(key) for url, key in json.loads(self._path.read_text(encoding="utf-8")).items()}
        except FileNotFoundError:
            return {}
        except (ValueError, AttributeError) as exc:
            # Carrying on without the pins would trust whoever answers first, which is what they are there to prevent.
            raise ValueError("not a JSON object with a key for every address") from exc

    def get(self, url: str) -> str | None:
        return self._load().get(url)

    def pin(self, url: str, hub: str) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        partial = self._path.with_name(f"{self._path.name}.{secrets.token_hex(4)}")
        partial.write_text(json.dumps({**self._load(), url: hub}, indent=2, sort_keys=True), encoding="utf-8")
        partial.replace(self._path)

    @property
    def path(self) -> Path:
        return self._path


def normalise_url(url: str, *, allow_http: bool = False) -> str:
    """Accept what people type, refuse what would be unsafe. One hub has one spelling, because its key is filed under it."""
    if "://" not in url:
        url = ("http://" if _is_local(urlsplit(f"//{url}").hostname or "") else "https://") + url
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port  # .port raises ValueError if it is not a port
    plain = is_plain(host) and " " not in host and "@" not in parts.netloc
    if parts.scheme not in ("http", "https") or not host or not plain or parts.query or parts.fragment:
        raise ValueError(f"{url!r} is not a hub address")
    if parts.path.strip("/"):
        raise ValueError(f"{url!r} should be just the hub's address, without {parts.path!r}")
    if parts.scheme == "http" and not _is_local(host) and not allow_http:
        raise InsecureHub(
            f"{url} is not encrypted, so somebody on the way could pose as the hub the first time you connect. "
            "Use https, or --allow-http if you trust the network in between."
        )
    name = f"[{host}]" if ":" in host else host
    usual = {"http": 80, "https": 443}[parts.scheme]
    return f"{parts.scheme}://{name}" + (f":{port}" if port not in (None, usual) else "")


def _is_local(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local")):
        return True
    with contextlib.suppress(ValueError):
        return ip_address(host).is_private
    return False


def _is_this_computer(host: str) -> bool:
    with contextlib.suppress(ValueError):
        return ip_address(host).is_loopback
    return host == "localhost" or host.endswith(".localhost")


class HubClient:
    """One hub, optionally as one identity. Safe to share between threads."""

    def __init__(
        self,
        url: str,
        known: KnownHubs,
        identity: Identity | None = None,
        *,
        http: httpx.Client | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.url = url
        self.identity = identity
        self._known = known
        self._http = http or httpx.Client(
            timeout=httpx.Timeout(30, connect=10),
            headers={"User-Agent": f"csci/{__version__}", "Accept-Encoding": "identity"},
            follow_redirects=False,
            # Whatever proxy this computer uses for the web, it does not lead back to this computer.
            trust_env=not _is_this_computer(urlsplit(url).hostname or ""),
        )
        self._clock = clock
        self._offset = 0.0
        self._hub: str | None = known.get(url)

    def close(self) -> None:
        self._http.close()

    @property
    def hub(self) -> str:
        """The hub's id, contacting it if this is the first use."""
        if self._hub is None:
            self.info()
        assert self._hub is not None
        return self._hub

    def info(self) -> HubInfo:
        """Say hello. Pins the hub's key on first contact and learns its clock."""
        question = Question("GET", "/v1/hub", new_nonce())
        status, body, signature = self._send("GET", "/v1/hub", {H_NONCE: question.nonce})
        try:
            info = HubInfo.from_json(body)
        except (ValidationError, CanonicalError):
            raise HubUnreachable(f"{self.url} does not look like a csci hub") from None
        if status != 200 or not verify_response(info.hub, question, status, body, signature):
            raise HubUnreachable(f"{self.url} answered without proof that it holds the hub's key")
        if self._hub is not None and info.hub != self._hub:
            raise HubKeyChanged(
                f"{self.url} used to be hub {short_id(self._hub)} and now claims to be {short_id(info.hub)}. Either the "
                "operator started a new hub, or somebody is impersonating it. Ask the operator through another channel. If "
                f"the change is genuine, remove the old key from {self._known.path}."
            )
        if self._hub is None:
            self._known.pin(self.url, info.hub)
            self._hub = info.hub
        self._offset = info.time - self._clock()
        return info

    # --- requests --------------------------------------------------------------------------------------

    def _send(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        content: bytes | Iterable[bytes] = b"",
        size: int = 0,
        max_bytes: int = MAX_SMALL_BYTES,
    ) -> tuple[int, bytes, str]:
        try:
            with self._http.stream(
                method, self.url + path, headers=headers, content=content, timeout=self._patience(size)
            ) as response:
                chunks, received = [], 0
                for chunk in _arriving(response):
                    received += len(chunk)
                    if received > max_bytes:
                        raise HubUnreachable("the hub's answer is unreasonably large")
                    chunks.append(chunk)
                return response.status_code, b"".join(chunks), response.headers.get(H_HUB_SIGNATURE, "")
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise self._unreachable(exc) from exc

    def _patience(self, sent: int) -> httpx.Timeout:
        """Time for the hub to digest what it was sent: to sync a large file to its disk, or to check 50,000 tasks.

        Giving up on it too early would mean to send all of it once more.
        """
        usual = self._http.timeout
        if sent < 2**20 or usual.read is None:
            return usual
        silence = min(usual.read + sent / DIGESTED_BYTES_PER_SECOND, LONGEST_SILENCE_SECONDS)
        return httpx.Timeout(connect=usual.connect, read=silence, write=usual.write, pool=usual.pool)

    def _unreachable(self, exc: Exception) -> HubUnreachable:
        return HubUnreachable(printable(f"cannot reach {self.url}: {str(exc) or type(exc).__name__}"))

    def _checked(self, question: Question, status: int, body: bytes, signature: str) -> bytes:
        """The body of a success. Refusals and trouble become exceptions, but only if the hub really said so."""
        if not verify_response(self.hub, question, status, body, signature):
            # A proxy's error page, a captive portal, or an impostor. None of them speak for the hub.
            raise HubUnreachable(f"{self.url} sent an answer (HTTP {status}) that is not signed by the hub")
        if status == 200:
            return body
        try:
            message = printable(str(parse_json(body)["error"]))
        except (CanonicalError, KeyError, TypeError):
            message = f"HTTP {status}"
        if status == 401:
            raise _SignAgain(status, f"the hub says: {message}")
        if status in (408, 429) or status >= 500:
            raise HubBusy(status, f"the hub says: {message}")
        raise HubRefused(status, message)

    def _parsed(self, body: bytes) -> Any:
        try:
            return parse_json(body)
        except CanonicalError as exc:
            raise HubGarbled(f"{self.url} sent an answer that this version of csci cannot read") from exc

    def get(self, path: str, max_bytes: int = MAX_ANSWER_BYTES) -> bytes:
        """An authenticated read."""
        nonce = new_nonce()
        try:
            asked = httpx.URL(self.url + path).path  # the way the hub will see it
        except (httpx.InvalidURL, UnicodeError):
            raise HubRefused(404, f"{path[:80]!r} cannot exist on a hub") from None
        answer = self._send("GET", path, {H_NONCE: nonce}, max_bytes=max_bytes)
        return self._checked(Question("GET", asked, nonce), *answer)

    def get_json(self, path: str, max_bytes: int = MAX_ANSWER_BYTES) -> Any:
        return self._parsed(self.get(path, max_bytes))

    def _signed(
        self,
        method: str,
        path: str,
        body_sha256: str,
        content: Callable[[], bytes | Iterable[bytes]],
        size: int,
        max_bytes: int = MAX_SMALL_BYTES,
    ) -> bytes:
        if self.identity is None:
            raise ValueError("this request needs an identity")
        for attempt in range(2):
            question = Question(method, path, new_nonce(), self.identity.id)
            now = int(self._clock() + self._offset)
            headers = sign_request(self.identity, self.hub, method, path, body_sha256, now, question.nonce)
            headers["Content-Length"] = str(size)  # so that the hub can turn down what is too large before it is sent
            try:
                return self._checked(question, *self._send(method, path, headers, content(), size, max_bytes))
            except _SignAgain:
                if attempt:
                    raise
                self._set_clock()  # most likely this computer's clock jumped, for example after sleeping
        raise AssertionError("unreachable")

    def _set_clock(self) -> None:
        try:
            self.info()
        except HubKeyChanged as exc:
            # We know this hub and it has just answered, so whoever speaks now is somebody in between.
            raise HubUnreachable(str(exc)) from exc

    def post(self, path: str, message: Model | None = None, max_bytes: int = MAX_SMALL_BYTES) -> Any:
        body = message.to_canonical() if message is not None else b"{}"
        return self._parsed(self._signed("POST", path, body_hash(body), lambda: body, len(body), max_bytes))

    def upload(self, path: str, data: bytes, cancel: threading.Event | None = None) -> None:
        """PUT a blob at ``path/<digest>``."""

        def pieces() -> Iterator[bytes]:
            for start in range(0, len(data), _CHUNK):
                _stop_if(cancel)
                yield data[start : start + _CHUNK]

        digest = digest_bytes(data)
        self._signed("PUT", f"{path}/{digest}", digest_hex(digest), pieces, len(data))

    def download(
        self,
        digest: str,
        store: BlobStore,
        max_bytes: int,
        cancel: threading.Event | None = None,
        announce: Callable[[int], None] = lambda _: None,
    ) -> None:
        """Fetch a public blob. Its name is its hash, so nothing needs to be signed.

        ``announce`` is told the size before anything is stored, if the hub says it, and may raise an exception.
        """
        try:
            with self._http.stream("GET", f"{self.url}/v1/blobs/{digest}") as response:
                if response.status_code != 200:
                    raise HubUnreachable(f"cannot download {digest}: HTTP {response.status_code}")
                announced = response.headers.get("Content-Length", "")
                if announced.isdecimal():
                    if int(announced[:20]) > max_bytes:
                        raise BlobTooLarge(f"blob is larger than {max_bytes} bytes")
                    announce(int(announced))
                store.put_stream(_arriving(response, cancel), digest, max_bytes)
        except httpx.HTTPError as exc:
            raise self._unreachable(exc) from exc

    def has_public(self, digest: str) -> bool:
        """Whether the hub already offers this file to everybody. No, if in doubt: uploading it again does no harm."""
        try:
            return self._http.head(f"{self.url}/v1/blobs/{digest}").status_code == 200
        except httpx.HTTPError:
            return False

    def proof(self, path: str) -> list[bytes]:
        """A Merkle proof. Raises ValueError if the hub itself, and nobody in between, sent something else instead."""
        body = self.get(path, MAX_SMALL_BYTES)
        try:
            return [base64.b64decode(item, validate=True) for item in parse_json(body)["proof"]]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"{self.url} sent something that is not a proof") from exc


def _stop_if(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise HubUnreachable("stopped on request")


def _arriving(response: httpx.Response, cancel: threading.Event | None = None) -> Iterator[bytes]:
    """An answer's body, piece by piece, for as long as it is wanted and keeps coming.

    As sent, without decompressing: a stranger could make a few bytes unpack to more than this computer's memory.
    """
    started, size = time.monotonic(), 0
    for chunk in response.iter_raw():
        _stop_if(cancel)
        size += len(chunk)
        if time.monotonic() - started > PATIENCE_SECONDS + size / SLOWEST_BYTES_PER_SECOND:
            raise HubUnreachable("the hub's answer takes unreasonably long")
        yield chunk


def printable(text: str, limit: int = 500) -> str:
    """Text from somebody else, made safe to show in a terminal."""
    return made_plain(text, limit)


def known_hubs(directory: Path) -> KnownHubs:
    return KnownHubs(directory / "known_hubs.json")
