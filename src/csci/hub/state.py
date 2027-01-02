"""What every part of the hub's state machine shares: storage, identity, clock, errors and small helpers."""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets
import shutil
import sqlite3
import time
from collections.abc import Callable, Sequence
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Final

from pydantic import TypeAdapter

from csci import __version__
from csci.blobs import BlobStore
from csci.canonical import parse_json
from csci.hub.config import GIB, HubConfig
from csci.hub.db import Database, row_or_none
from csci.hub.log import TransparencyLog
from csci.hub.meter import Meter
from csci.identity import Identity
from csci.model import CertificatePolicy, Limits, Outcome, Policy, QuorumPolicy, Unit
from csci.protocol import HubInfo
from csci.runtime.abi import RUNTIME_ID, WASM_PAGE
from csci.runtime.sandbox import memory_needed
from csci.text import made_plain
from csci.worker.platform import total_memory

MEGA: Final = 10**6
RECENTLY_SEEN_SECONDS: Final = 600
# After how many seconds a task is held or waits for suspiciously long, in SQL. It depends on the fuel that it may use.
PATIENCE: Final = "min(:longest, max(:patience, json_extract({unit}, '$.limits.fuel') / 1e9))"
MAX_PATIENCE_SECONDS: Final = 4 * 3600
HUB_MEMORY_BYTES: Final = 2**27  # for everything but the referee's sandbox
SPARE_MEMORY_BYTES: Final = memory_needed(Limits(memory_bytes=WASM_PAGE)) + HUB_MEMORY_BYTES
_POLICY: Final[TypeAdapter[QuorumPolicy | CertificatePolicy]] = TypeAdapter(Policy)


class HubError(Exception):
    """A request the hub declines. ``status`` is the HTTP status it maps to."""

    status = 400


class NotFound(HubError):
    status = 404


class Forbidden(HubError):
    status = 403


class Conflict(HubError):
    status = 409


class Gone(HubError):
    """The work is no longer wanted. The harness stops computing."""

    status = 410


class TooMany(HubError):
    status = 429


class OutOfSpace(HubError):
    status = 507


class Missing(HubError):
    """Something the hub promised to keep is not on its disk. That is for the operator to repair, not a mistake of the caller."""

    status = 503


class HubState:
    """Everything one hub knows, below one directory."""

    def __init__(
        self,
        root: Path,
        config: HubConfig | None = None,
        *,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
        durable: bool = True,
        meter: Meter | None = None,
    ) -> None:
        self.root = root
        self.meter = meter or Meter()  # what happens here, for the operator's monitoring
        self.config = config or HubConfig.load(root / "hub.toml")
        # The largest task to accept. If this machine does not have what the operator allows, the system would stop the referee
        # in the middle of a task, again and again, and the computation would fail.
        memory = total_memory()
        self.max_memory_bytes = max(WASM_PAGE, min(self.config.referee_memory_bytes, memory - SPARE_MEMORY_BYTES))
        self.memory_for_referee = memory - HUB_MEMORY_BYTES
        self.identity = Identity.load(root / "hub.pem")
        self.blobs = BlobStore(root / "blobs", durable=durable)
        self.now = clock
        self._random = rng or random.SystemRandom()
        self.db = Database(root / "hub.db", durable=durable)
        self.db.on_write = self.meter.wrote
        try:
            self.log = TransparencyLog(self.db, self.identity, root / "checkpoint")
            with self.db.write() as tx:
                self._prepare(tx)
        except BaseException:
            self.db.close()
            raise

    def _prepare(self, tx: sqlite3.Connection) -> None:
        """What has to be in order before anything else happens. Raises if this hub must not be opened."""
        tx.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('network_key', ?)", (secrets.token_hex(32),))
        key = tx.execute("SELECT value FROM meta WHERE key = 'network_key'").fetchone()[0]
        self._network_key = bytes.fromhex(key)
        self._publish_blob(tx, self.blobs.put(b""))  # every empty stdout and stderr

    @staticmethod
    def create(
        root: Path,
        name: str,
        trusted_proxies: Sequence[str] = (),
        referee_memory_bytes: int = 2 * GIB,
        *,
        proxy_sends_files: bool = False,
    ) -> Identity:
        """Set up a new hub directory. Refuses to touch an existing one."""
        settings = HubConfig.first_file(
            name, trusted_proxies, referee_memory_bytes, proxy_sends_files=proxy_sends_files
        )
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if any(root.iterdir()):
            raise Conflict(f"{root} is not empty")
        identity = Identity.generate()
        identity.save(root / "hub.pem")
        (root / "hub.toml").write_text(settings, encoding="utf-8")
        return identity

    def close(self) -> None:
        self.db.close()

    def check_disk(self) -> None:
        """Refuse whatever would need more space while there is still enough to finish what was begun."""
        if shutil.disk_usage(self.root).free < self.config.min_free_bytes:
            raise OutOfSpace("the hub is low on disk space")

    @property
    def patience(self) -> dict[str, float]:
        """What :data:`PATIENCE` refers to."""
        return {"patience": self.config.straggler_seconds, "longest": MAX_PATIENCE_SECONDS}

    @property
    def id(self) -> str:
        return self.identity.id

    def info(self) -> HubInfo:
        return HubInfo(
            hub=self.id,
            name=self.config.name,
            version=__version__,
            runtime=RUNTIME_ID,
            time=int(self.now()),
            registration=self.config.registration,
            heartbeat_seconds=max(1, int(self.config.lease_seconds / 3)),
            max_fuel=self.config.max_fuel,
            max_memory_bytes=self.max_memory_bytes,
        )

    def remember_nonce(self, identity: str, nonce: str, expires_at: int) -> None:
        """Refuse a request that was already served."""
        try:
            with self.db.write() as tx:
                tx.execute(
                    "INSERT INTO nonces (identity, nonce, expires_at) VALUES (?, ?, ?)", (identity, nonce, expires_at)
                )
        except sqlite3.IntegrityError:
            raise Conflict("this request was already received") from None

    def network_of(self, address: str) -> str:
        """An opaque label for the network an address belongs to. Only this keyed hash is ever stored.

        Used to avoid counting one household as two independent volunteers. On public networks that is the /24 or /48
        around the address; on private ones, every address is its own network.
        """
        try:
            ip = ip_address(address)
        except ValueError:
            place = address
        else:
            if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            bits = (24 if ip.version == 4 else 48) if ip.is_global else ip.max_prefixlen
            place = str(ip_network(f"{ip}/{bits}", strict=False))
        return hmac.new(self._network_key, place.encode(), hashlib.sha256).hexdigest()[:16]

    def _publish_blob(self, tx: sqlite3.Connection, digest: str) -> None:
        tx.execute("INSERT OR IGNORE INTO public_blobs (digest, size) VALUES (?, ?)", (digest, self.blobs.size(digest)))

    @staticmethod
    def _job(tx: sqlite3.Connection, job: int) -> sqlite3.Row:
        row: sqlite3.Row = tx.execute("SELECT * FROM jobs WHERE id = ?", (job,)).fetchone()
        return row

    @staticmethod
    def _already_public(tx: sqlite3.Connection, core_key: str, job: int = -1) -> bool:
        """Whether some answer to this work is in the public log, right or wrong.

        Agreeing with it would then prove only that a volunteer can read. A failure is no answer: that a task ran out of fuel
        does not say what it gives with more.
        """
        query = (
            "SELECT 1 FROM jobs WHERE core_key = ? AND id != ? AND receipt IS NOT NULL "
            "AND json_extract(outcome, '$.status') = 'ok' LIMIT 1"
        )
        return row_or_none(tx.execute(query, (core_key, job))) is not None

    # --- implemented further down the chain ------------------------------------------------------------

    def _evaluate(self, tx: sqlite3.Connection, job_id: int) -> None:
        raise NotImplementedError

    def _reopen(self, tx: sqlite3.Connection, job: int) -> None:
        raise NotImplementedError

    def _send_to_review(self, tx: sqlite3.Connection, job: int, reason: str) -> None:
        raise NotImplementedError


def unit_of(job: sqlite3.Row) -> Unit:
    return Unit.from_json(job["unit"])


def policy_of(job: sqlite3.Row) -> QuorumPolicy | CertificatePolicy:
    return _POLICY.validate_python(parse_json(job["policy"]))


def outcome_of(row: sqlite3.Row) -> Outcome:
    """The outcome stored with a vote or an accepted job."""
    return Outcome.from_json(row["outcome"])


def clean(text: str) -> str:
    """Text from strangers, made safe to show in a terminal."""
    return made_plain(text, 500)
