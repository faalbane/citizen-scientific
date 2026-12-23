"""Talk to a hub: sign what we send, check who answers.

A hub's public key is pinned the first time a URL is used, like an SSH host key. From then on, any answer that is not signed
by that key over this very request is treated as a network problem and never as something the hub said.
"""

from __future__ import annotations

import base64
import contextlib
import json
import secrets
import time
from collections.abc import Callable, Iterable, Iterator
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

import httpx
from pydantic import ValidationError

from csci import __version__
from csci.blobs import BlobStore
from csci.canonical import CanonicalError, digest_bytes, digest_hex, parse_json
from csci.identity import Identity, short_id
from csci.model import Model
from csci.protocol import HubInfo
from csci.transport import H_HUB_SIGNATURE, H_NONCE, body_hash, new_nonce, sign_request, verify_response

MAX_ANSWER_BYTES: Final = 256 * 2**20
_CHUNK: Final = 1 << 18


class HubUnreachable(Exception):
    """No authentic answer. Worth trying again later."""


class HubRefused(Exception):
    """The hub itself declined the request."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class HubKeyChanged(Exception):
    """A different key answers at a URL we know."""


class InsecureHub(Exception):
    """The URL would expose the first contact with a hub to anybody on the network path."""


class KnownHubs:
    """Pinned hub keys, one per URL."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def _load(self) -> dict[str, str]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        return {str(url): str(key) for url, key in data.items()}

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
    """Accept what people type, refuse what would be unsafe."""
    if "://" not in url:
        host = url.split("/", 1)[0].rsplit(":", 1)[0]
        url = ("http://" if _is_local(host) else "https://") + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment or parts.username:
        raise ValueError(f"{url!r} is not a hub address")
    if parts.path.strip("/"):
        raise ValueError(f"{url!r} should be just the hub's address, without {parts.path!r}")
    if parts.scheme == "http" and not _is_local(parts.hostname) and not allow_http:
        raise InsecureHub(
            f"{url} is not encrypted, so somebody on the way could pose as the hub the first time you connect. "
            "Use https, or --allow-http if you trust the network in between."
        )
    return f"{parts.scheme}://{parts.netloc}"


def _is_local(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local")):
        return True
    with contextlib.suppress(ValueError):
        return ip_address(host.strip("[]")).is_private
    return False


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
            timeout=httpx.Timeout(30, connect=10), headers={"User-Agent": f"csci/{__version__}"}, follow_redirects=False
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
        nonce = new_nonce()
        status, body, signature = self._send("GET", "/v1/hub", {H_NONCE: nonce}, b"")
        try:
            info = HubInfo.from_json(body)
        except (ValidationError, CanonicalError):
            raise HubUnreachable(f"{self.url} does not look like a csci hub") from None
        if self._hub is not None and info.hub != self._hub:
            raise HubKeyChanged(
                f"{self.url} used to be hub {short_id(self._hub)} and now claims to be {short_id(info.hub)}. Either the "
                "operator started a new hub, or somebody is impersonating it. Ask the operator through another channel. If "
                f"the change is genuine, remove the old key from {self._known.path}."
            )
        if status != 200 or not verify_response(info.hub, nonce, status, body, signature):
            raise HubUnreachable(f"{self.url} answered without proof that it holds the hub's key")
        if self._hub is None:
            self._known.pin(self.url, info.hub)
            self._hub = info.hub
        self._offset = info.time - self._clock()
        return info

    # --- requests --------------------------------------------------------------------------------------

    def _send(
        self, method: str, path: str, headers: dict[str, str], content: bytes | Iterable[bytes]
    ) -> tuple[int, bytes, str]:
        try:
            with self._http.stream(method, self.url + path, headers=headers, content=content) as response:
                chunks, size = [], 0
                for chunk in response.iter_bytes(_CHUNK):
                    size += len(chunk)
                    if size > MAX_ANSWER_BYTES:
                        raise HubUnreachable("the hub's answer is unreasonably large")
                    chunks.append(chunk)
                return response.status_code, b"".join(chunks), response.headers.get(H_HUB_SIGNATURE, "")
        except httpx.HTTPError as exc:
            raise HubUnreachable(f"cannot reach {self.url}: {exc or type(exc).__name__}") from exc

    def _checked(self, nonce: str, status: int, body: bytes, signature: str) -> bytes:
        if not verify_response(self.hub, nonce, status, body, signature):
            # A proxy's error page, a captive portal, or an impostor. None of them speak for the hub.
            raise HubUnreachable(f"{self.url} sent an answer (HTTP {status}) that is not signed by the hub")
        if status != 200:
            try:
                message = str(parse_json(body)["error"])
            except (CanonicalError, KeyError, TypeError):
                message = f"HTTP {status}"
            raise HubRefused(status, printable(message))
        return body

    def get(self, path: str) -> bytes:
        """An authenticated read."""
        hub = self.hub
        nonce = new_nonce()
        assert hub
        return self._checked(nonce, *self._send("GET", path, {H_NONCE: nonce}, b""))

    def get_json(self, path: str) -> Any:
        return parse_json(self.get(path))

    def _signed(
        self, method: str, path: str, body_sha256: str, content: Callable[[], bytes | Iterable[bytes]]
    ) -> bytes:
        if self.identity is None:
            raise ValueError("this request needs an identity")
        for attempt in range(2):
            nonce, now = new_nonce(), int(self._clock() + self._offset)
            headers = sign_request(self.identity, self.hub, method, path, body_sha256, now, nonce)
            try:
                return self._checked(nonce, *self._send(method, path, headers, content()))
            except HubRefused as refusal:
                if refusal.status != 401 or attempt:
                    raise
                self.info()  # most likely this computer's clock jumped, for example after sleeping
        raise AssertionError("unreachable")

    def post(self, path: str, message: Model | None = None) -> Any:
        body = message.to_canonical() if message is not None else b"{}"
        return parse_json(self._signed("POST", path, body_hash(body), lambda: body))

    def upload(self, path: str, data: bytes) -> None:
        """PUT a blob at ``path/<digest>``."""

        def pieces() -> Iterator[bytes]:
            for start in range(0, len(data), _CHUNK):
                yield data[start : start + _CHUNK]

        digest = digest_bytes(data)
        self._signed("PUT", f"{path}/{digest}", digest_hex(digest), pieces)

    def download(self, digest: str, store: BlobStore, max_bytes: int) -> None:
        """Fetch a public blob. Its name is its hash, so nothing needs to be signed."""
        try:
            with self._http.stream("GET", f"{self.url}/v1/blobs/{digest}") as response:
                if response.status_code != 200:
                    raise HubUnreachable(f"cannot download {digest}: HTTP {response.status_code}")
                store.put_stream(response.iter_bytes(_CHUNK), digest, max_bytes)
        except httpx.HTTPError as exc:
            raise HubUnreachable(f"cannot download {digest}: {exc or type(exc).__name__}") from exc

    def proof(self, path: str) -> list[bytes]:
        return [base64.b64decode(item, validate=True) for item in self.get_json(path)["proof"]]


def printable(text: str, limit: int = 500) -> str:
    """Text from somebody else, made safe to show in a terminal."""
    return "".join(char if char.isprintable() else " " for char in text)[:limit].strip()


def known_hubs(directory: Path) -> KnownHubs:
    return KnownHubs(directory / "known_hubs.json")
