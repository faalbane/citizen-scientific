"""The hub's state machine: who computes what, and when a result is believed.

Rules worth knowing before reading the code:

* A *job* is one unit under one verification policy. Runs that need the same job share it.
* Only votes and the referee decide anything. The referee is this machine re-running a unit, or a certificate's checker,
  in the same sandbox volunteers use.
* Every public method is one transaction. If the process dies, the change happened completely or not at all.
* Nobody is punished for a task that never gets an accepted result: a buggy kernel is not the volunteers' fault.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets
import shutil
import sqlite3
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Final, Literal

from pydantic import TypeAdapter

from csci import __version__
from csci.blobs import BlobStore
from csci.canonical import canonical_json, parse_json
from csci.dag import GraphError, MissingOutput, Plan, plan, resolve
from csci.evidence import AcceptEntry, AuditEntry, Claims, RetractEntry, RunEntry, Submission, Vote
from csci.hub.config import TEMPLATE, HubConfig
from csci.hub.db import Database, row_or_none
from csci.hub.log import TransparencyLog
from csci.identity import Identity
from csci.model import CertificatePolicy, Manifest, Node, Outcome, Policy, QuorumPolicy, Unit, policy_digest
from csci.protocol import (
    HubInfo,
    LeaseGrant,
    LeaseReply,
    LeaseRequest,
    RegisterRequest,
    ReleaseRequest,
    VoteReply,
    VoteRequest,
)
from csci.runtime.abi import RUNTIME_ID

MAX_CLAIMS: Final = 5  # certificate claims to try before the referee takes over
MAX_ERRORS_PER_WORKER: Final = 2  # attempts at one task by one machine that keeps failing to run it
ERROR_WORKERS: Final = 3  # machines that failed to run a task before the referee takes over
MAX_REFEREE_ERRORS: Final = 3
MIN_STRIKES: Final = 3
LEASE_WINDOW: Final = 256  # tasks to choose from at random
EXPOSED_POOL: Final = 4
RECENTLY_SEEN_SECONDS: Final = 600
MAX_NEW_WORKERS_PER_NETWORK: Final = 100  # per day
AUDIT_QUEUE_LIMIT: Final = 1000
AUDIT_RETRY_SECONDS: Final = 3600
UNREFERENCED_BLOB_SECONDS: Final = 24 * 3600

_POLICY: Final[TypeAdapter[QuorumPolicy | CertificatePolicy]] = TypeAdapter(Policy)

ReviewKind = Literal["check", "audit", "stuck", "background"]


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


@dataclass(frozen=True)
class Claim:
    """A certificate vote waiting for its checker."""

    vote: int
    outcome: Outcome


@dataclass(frozen=True)
class Review:
    """Something for the referee to execute."""

    job: int
    kind: ReviewKind
    unit: Unit
    policy: QuorumPolicy | CertificatePolicy
    claims: tuple[Claim, ...]


def votes_needed(quorum: int, lead: int, others: int) -> int:
    """How many more votes the leading outcome needs: a quorum, and more support than all rivals together."""
    return max(quorum - lead, others - lead + 1, 0)


def max_votes(quorum: int) -> int:
    """After this many votes without a winner, something is wrong and the referee decides."""
    return 3 * quorum + 2


class Hub:
    """All state of one hub, below one directory."""

    def __init__(
        self,
        root: Path,
        config: HubConfig | None = None,
        *,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
        durable: bool = True,
    ) -> None:
        self.root = root
        self.config = config or HubConfig.load(root / "hub.toml")
        self.identity = Identity.load(root / "hub.pem")
        self.db = Database(root / "hub.db", durable=durable)
        self.blobs = BlobStore(root / "blobs", durable=durable)
        self.log = TransparencyLog(self.db, self.identity, root / "checkpoint")
        self.now = clock
        self._random = rng or random.SystemRandom()
        self._start()

    @staticmethod
    def create(root: Path, name: str) -> Identity:
        """Set up a new hub directory. Refuses to touch an existing one."""
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if any(root.iterdir()):
            raise Conflict(f"{root} is not empty")
        identity = Identity.generate()
        identity.save(root / "hub.pem")
        quoted = canonical_json(name).decode("utf-8")  # a JSON string is a valid TOML basic string
        (root / "hub.toml").write_text(TEMPLATE.format(name=quoted), encoding="utf-8")
        return identity

    def _start(self) -> None:
        with self.db.write() as tx:
            tx.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('network_key', ?)", (secrets.token_hex(32),))
            key = tx.execute("SELECT value FROM meta WHERE key = 'network_key'").fetchone()[0]
            self._network_key = bytes.fromhex(key)
            self._publish_blob(tx, self.blobs.put(b""))  # every empty stdout and stderr
            foreign = row_or_none(
                tx.execute(
                    "SELECT r.id FROM runs r JOIN nodes n ON n.run = r.id JOIN jobs j ON j.id = n.job "
                    "WHERE r.state = 'running' AND j.state IN ('open', 'review') "
                    "AND json_extract(j.unit, '$.runtime') != ? LIMIT 1",
                    (RUNTIME_ID,),
                )
            )
            if foreign is not None:
                raise Conflict(
                    f"run {foreign['id']} was started under another runtime than this version's {RUNTIME_ID}. Finish or "
                    "cancel it with the csci version that started it, then upgrade."
                )
            # Volunteers kept computing while the hub was down; do not hold that against them.
            deadline = self.now() + self.config.lease_seconds
            tx.execute("UPDATE leases SET expires_at = max(expires_at, ?) WHERE state = 'active'", (deadline,))

    def close(self) -> None:
        self.db.close()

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
        )

    # --- requests --------------------------------------------------------------------------------------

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
        """An opaque label for the network an address belongs to, or "" for this machine and private networks.

        Used to avoid counting one household as two independent volunteers. Only a keyed hash is stored.
        """
        try:
            ip = ip_address(address)
        except ValueError:
            return ""
        if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            return ""
        prefix = ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)
        return hmac.new(self._network_key, str(prefix).encode(), hashlib.sha256).hexdigest()[:16]

    # --- volunteers ------------------------------------------------------------------------------------

    def register(self, worker: str, request: RegisterRequest, network: str = "") -> None:
        now = self.now()
        with self.db.write() as tx:
            known = row_or_none(tx.execute("SELECT status FROM workers WHERE id = ?", (worker,)))
            if known is None and network:
                recent = tx.execute(
                    "SELECT count(*) FROM workers WHERE network = ? AND created_at > ?", (network, now - 86400)
                ).fetchone()[0]
                if recent >= MAX_NEW_WORKERS_PER_NETWORK:
                    raise TooMany("too many new volunteers from this network today; please try again tomorrow")
            tx.execute(
                "INSERT INTO workers (id, name, platform, status, network, created_at, seen_at) "
                "VALUES (?, ?, ?, 'active', ?, ?, ?) ON CONFLICT (id) DO UPDATE SET "
                "name = excluded.name, platform = excluded.platform, network = excluded.network, seen_at = excluded.seen_at",
                (worker, request.name, request.platform, network, now, now),
            )

    def _worker(self, tx: sqlite3.Connection, worker: str) -> sqlite3.Row:
        row = row_or_none(tx.execute("SELECT * FROM workers WHERE id = ?", (worker,)))
        if row is None:
            raise NotFound("this volunteer is not registered here")
        if row["status"] != "active":
            raise Forbidden(f"this volunteer is suspended: {row['status_reason']}")
        return row

    def lease(self, worker: str, request: LeaseRequest, network: str = "") -> LeaseReply:
        """Hand out up to ``request.slots`` tasks."""
        if request.runtime != RUNTIME_ID:
            raise Conflict(
                f"this hub needs runtime {RUNTIME_ID}, which csci {__version__} provides; yours is {request.runtime}"
            )
        if shutil.disk_usage(self.root).free < self.config.min_free_bytes:
            raise OutOfSpace("the hub is low on disk space and is not handing out work")
        now = self.now()
        with self.db.write() as tx:
            row = self._worker(tx, worker)
            tx.execute(
                "UPDATE workers SET seen_at = ?, memory_bytes = ?, network = ? WHERE id = ?",
                (now, request.memory_bytes, network, worker),
            )
            if self.config.registration == "approved" and not row["approved"]:
                return LeaseReply(leases=[], retry_after=60, waiting={"waiting for the operator's approval": 1})
            held = tx.execute(
                "SELECT count(*) FROM leases WHERE worker = ? AND state = 'active'", (worker,)
            ).fetchone()[0]
            room = min(request.slots, self.config.max_leases_per_worker - held)
            jobs = self._choose_jobs(tx, worker, network, request.memory_bytes, room) if room > 0 else []
            grants = [self._grant(tx, job, pool, worker, network) for job, pool in jobs]
            if grants:
                return LeaseReply(leases=grants, retry_after=0, waiting={})
            waiting = self._why_no_work(tx, worker, request.memory_bytes)
            return LeaseReply(leases=[], retry_after=5 if waiting else 30, waiting=waiting)

    # A volunteer may not take a task it already voted on, currently holds, or repeatedly failed to run.
    _MAY_TAKE: Final = (
        "j.memory_bytes <= :memory "
        "AND NOT EXISTS (SELECT 1 FROM votes v WHERE v.job = j.id AND v.worker = :worker) "
        "AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.worker = :worker AND l.state = 'active') "
        "AND (SELECT count(*) FROM leases l WHERE l.job = j.id AND l.worker = :worker AND l.state = 'error') "
        f"< {MAX_ERRORS_PER_WORKER}"
    )
    _SAME_NETWORK: Final = (
        "(:network != '' AND EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.network = :network "
        "AND l.state IN ('active', 'voted')))"
    )

    def _choose_jobs(
        self, tx: sqlite3.Connection, worker: str, network: str, memory: int, room: int
    ) -> list[tuple[int, int]]:
        """Pick tasks as (job, size of the pool it was drawn from).

        The draw is random on purpose. If the next task were predictable, two colluding volunteers could ask at the same
        moment and reliably receive the same one.
        """
        bind = {"worker": worker, "network": network, "memory": memory, "window": LEASE_WINDOW}
        rows = tx.execute(
            f"SELECT j.id, {self._SAME_NETWORK} AS neighbour FROM jobs j WHERE j.state = 'open' AND j.wanted > 0 "
            f"AND {self._MAY_TAKE} ORDER BY neighbour, j.height DESC, j.id LIMIT :window",
            bind,
        ).fetchall()
        # Another machine on the same network is acceptable, but only if nothing else is left to do.
        preferred = [row["id"] for row in rows if not row["neighbour"]] or [row["id"] for row in rows]
        chosen = self._random.sample(preferred, min(room, len(preferred)))
        if chosen:
            return [(job, len(preferred)) for job in chosen]
        # Idle volunteers take a second look at tasks that have been out for suspiciously long, so that nobody can stall
        # a computation by holding on to work.
        row = row_or_none(
            tx.execute(
                "SELECT j.id FROM jobs j WHERE j.state = 'open' AND j.wanted = 0 "
                "AND (SELECT max(l.issued_at) FROM leases l WHERE l.job = j.id AND l.state = 'active') < :late "
                f"AND {self._MAY_TAKE} ORDER BY j.height DESC, j.id LIMIT 1",
                {**bind, "late": self.now() - self.config.straggler_seconds},
            )
        )
        return [] if row is None else [(row["id"], 1)]

    def _grant(self, tx: sqlite3.Connection, job: int, pool: int, worker: str, network: str) -> LeaseGrant:
        now, lease = self.now(), secrets.token_hex(16)
        # An expired lease can come back to life, but nobody may hold the same task twice: the second could never vote.
        tx.execute(
            "UPDATE leases SET state = 'revoked' WHERE job = ? AND worker = ? AND state = 'expired'", (job, worker)
        )
        tx.execute(
            "INSERT INTO leases (id, job, worker, network, state, pool, issued_at, expires_at) "
            "VALUES (?, ?, ?, ?, 'active', ?, ?, ?)",
            (lease, job, worker, network, pool, now, now + self.config.lease_seconds),
        )
        tx.execute("UPDATE jobs SET wanted = max(wanted - 1, 0), changed_at = ? WHERE id = ?", (now, job))
        row = self._job(tx, job)
        return LeaseGrant(lease=lease, unit=_unit(row), policy=_policy(row))

    def _why_no_work(self, tx: sqlite3.Connection, worker: str, memory: int) -> dict[str, int]:
        row = tx.execute(
            "SELECT count(*) FILTER (WHERE state = 'review') AS review, "
            "count(*) FILTER (WHERE state = 'open' AND memory_bytes > :memory) AS memory, "
            "count(*) FILTER (WHERE state = 'open' AND memory_bytes <= :memory AND EXISTS "
            "  (SELECT 1 FROM votes v WHERE v.job = jobs.id AND v.worker = :worker)) AS voted, "
            "count(*) FILTER (WHERE state = 'open' AND memory_bytes <= :memory AND NOT EXISTS "
            "  (SELECT 1 FROM votes v WHERE v.job = jobs.id AND v.worker = :worker)) AS others "
            "FROM jobs WHERE state IN ('open', 'review')",
            {"worker": worker, "memory": memory},
        ).fetchone()
        reasons = {
            "you did your part, waiting for another volunteer to confirm": row["voted"],
            "being computed by other volunteers": row["others"],
            "being double-checked by the hub": row["review"],
            "needs more memory than you offer": row["memory"],
        }
        return {reason: count for reason, count in reasons.items() if count}

    def _lease(self, tx: sqlite3.Connection, worker: str, lease: str) -> tuple[sqlite3.Row, sqlite3.Row]:
        """The caller's lease and its job. An expired lease is as good as new while the task is undecided."""
        self._worker(tx, worker)
        row = row_or_none(tx.execute("SELECT * FROM leases WHERE id = ? AND worker = ?", (lease, worker)))
        if row is None:
            raise NotFound("no such lease")
        return row, self._job(tx, row["job"])

    def heartbeat(self, worker: str, lease: str) -> None:
        """Keep a lease alive, or raise :class:`Gone` if its result is no longer wanted."""
        now = self.now()
        with self.db.write() as tx:
            row, job = self._lease(tx, worker, lease)
            tx.execute("UPDATE workers SET seen_at = ? WHERE id = ?", (now, worker))
            if job["state"] not in ("open", "review"):
                raise Gone(f"this task is already {job['state']}")
            if row["state"] not in ("active", "expired"):
                raise Gone(f"this lease is {row['state']}")
            if now - row["issued_at"] > self.config.max_lease_seconds:
                raise Gone("this lease has reached its maximum duration")
            tx.execute(
                "UPDATE leases SET state = 'active', expires_at = ? WHERE id = ?",
                (now + self.config.lease_seconds, lease),
            )
            if row["state"] == "expired":
                self._evaluate(tx, job["id"])

    def release(self, worker: str, lease: str, request: ReleaseRequest) -> None:
        """Give a task back unfinished."""
        polite = request.reason in ("shutdown", "declined", "cancelled")
        with self.db.write() as tx:
            row, job = self._lease(tx, worker, lease)
            if row["state"] not in ("active", "expired"):
                return
            detail = _printable(f"{request.reason}: {request.detail}")
            state = "released" if polite else "error"
            tx.execute("UPDATE leases SET state = ?, detail = ? WHERE id = ?", (state, detail, lease))
            if not polite:
                tx.execute("UPDATE workers SET errors = errors + 1 WHERE id = ?", (worker,))
                failed_on = tx.execute(
                    "SELECT count(DISTINCT worker) FROM leases WHERE job = ? AND state = 'error'", (job["id"],)
                ).fetchone()[0]
                if failed_on >= ERROR_WORKERS and job["state"] == "open":
                    # Either the task is impossible or somebody is sabotaging it. This machine finds out which.
                    self._send_to_review(tx, job["id"], "stuck")
                    return
            self._evaluate(tx, job["id"])

    # --- results ---------------------------------------------------------------------------------------

    def upload_allowance(self, worker: str, lease: str, digest: str) -> int:
        """How many bytes this lease may still upload."""
        with self.db.read() as tx:
            row, job = self._lease(tx, worker, lease)
            if job["state"] not in ("open", "review") or row["state"] not in ("active", "expired"):
                raise Gone("this result is no longer needed")
            used = tx.execute(
                "SELECT coalesce(sum(size), 0) FROM uploads WHERE lease = ? AND digest != ?", (lease, digest)
            ).fetchone()[0]
            return int(max(_unit(job).limits.output_bytes - used, 0))

    def uploaded(self, lease: str, digest: str, size: int) -> None:
        with self.db.write() as tx:
            tx.execute("INSERT OR REPLACE INTO uploads (lease, digest, size) VALUES (?, ?, ?)", (lease, digest, size))

    def vote(self, worker: str, lease: str, request: VoteRequest) -> VoteReply:
        """Record a volunteer's signed result."""
        attestation, outcome = request.vote.attestation, request.outcome
        with self.db.write() as tx:
            row, job = self._lease(tx, worker, lease)
            earlier = row_or_none(tx.execute("SELECT * FROM votes WHERE job = ? AND worker = ?", (job["id"], worker)))
            if earlier is not None:
                if earlier["outcome_key"] != outcome.digest:
                    raise Conflict("you already returned a different result for this task")
                return VoteReply(state="counted")  # a retry after a lost response
            if row["state"] not in ("active", "expired", "revoked"):
                raise Gone(f"this lease is {row['state']}")
            self._check_vote(tx, worker, lease, job, request)
            late = job["state"] not in ("open", "review")
            verdict = "pending"
            if late:
                accepted = Outcome.from_wire(parse_json(job["outcome"])) if job["state"] == "accepted" else None
                if accepted is None or job["mode"] != "quorum":
                    verdict = "void"
                else:
                    verdict = "accepted" if accepted.digest == attestation.outcome else "rejected"
            tx.execute(
                "INSERT INTO votes (job, worker, network, lease, outcome_key, outcome, vote, verdict, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    job["id"],
                    worker,
                    row["network"],
                    lease,
                    attestation.outcome,
                    outcome.to_canonical().decode("utf-8"),
                    request.vote.to_canonical().decode("utf-8"),
                    verdict,
                    self.now(),
                ),
            )
            tx.execute("UPDATE leases SET state = 'voted' WHERE id = ?", (lease,))
            tx.execute("UPDATE workers SET seen_at = ? WHERE id = ?", (self.now(), worker))
            if late:
                self._credit(tx, worker, verdict, outcome.fuel)
            else:
                self._evaluate(tx, job["id"])
            return VoteReply(state="late" if late else "counted")

    def _check_vote(
        self, tx: sqlite3.Connection, worker: str, lease: str, job: sqlite3.Row, request: VoteRequest
    ) -> None:
        attestation, outcome, unit, policy = request.vote.attestation, request.outcome, _unit(job), _policy(job)
        expected = {
            "hub": self.id,
            "worker": worker,
            "unit": job["unit_key"],
            "policy": job["policy_key"],
            "outcome": outcome.digest,
        }
        for name, value in expected.items():
            if getattr(attestation, name) != value:
                raise HubError(f"the attestation names a different {name}")
        if not request.vote.is_valid():
            raise Forbidden("the attestation's signature is not valid")
        if self.log.view(tx, attestation.log.size) != attestation.log:
            raise Conflict("the attestation refers to a log this hub never had")
        if outcome.fuel > unit.limits.fuel:
            raise HubError("the outcome claims more fuel than the task allows")
        if isinstance(policy, CertificatePolicy):
            if outcome.certified(policy.outputs) != outcome:
                raise HubError("a certificate result must contain exactly the certified outputs")
        elif not {"stdout", "stderr"} <= outcome.outputs.keys():
            raise HubError("the outcome must list stdout and stderr")
        for name, digest in outcome.outputs.items():
            here = tx.execute(
                "SELECT EXISTS (SELECT 1 FROM uploads WHERE lease = ? AND digest = ?) "
                "OR EXISTS (SELECT 1 FROM public_blobs WHERE digest = ?)",
                (lease, digest, digest),
            ).fetchone()[0]
            if not here:
                raise HubError(f"output {name} was not uploaded")

    # --- deciding --------------------------------------------------------------------------------------

    @staticmethod
    def _job(tx: sqlite3.Connection, job: int) -> sqlite3.Row:
        row: sqlite3.Row = tx.execute("SELECT * FROM jobs WHERE id = ?", (job,)).fetchone()
        return row

    def _evaluate(self, tx: sqlite3.Connection, job_id: int) -> None:
        """Work out what an open job needs next. Depends only on its current votes and leases, so it is safe to repeat."""
        job = self._job(tx, job_id)
        if job["state"] != "open":
            return
        votes = tx.execute(
            "SELECT v.*, w.accepted, w.approved, l.pool FROM votes v JOIN workers w ON w.id = v.worker "
            "JOIN leases l ON l.id = v.lease WHERE v.job = ? AND v.verdict IN ('pending', 'refuted') ORDER BY v.id",
            (job_id,),
        ).fetchall()
        pending = [vote for vote in votes if vote["verdict"] == "pending"]
        policy = _policy(job)
        if isinstance(policy, CertificatePolicy):
            if any(_outcome(vote).status == "ok" for vote in pending):
                self._send_to_review(tx, job_id, "check")
                return
            quorum, limit = 2, MAX_CLAIMS  # a checker cannot vouch for a failure, so failures need agreement instead
        else:
            quorum, limit = policy.quorum, max_votes(policy.quorum)

        tally = Counter(vote["outcome_key"] for vote in pending)
        leader, lead = max(tally.items(), key=lambda item: (item[1], item[0]), default=("", 0))
        needed = votes_needed(quorum, lead, len(pending) - lead)
        audit_welcome = False
        if needed == 0:
            supporters = [vote for vote in pending if vote["outcome_key"] == leader]
            next_step = self._confidence(tx, job, supporters, spare=lead - quorum)
            if next_step == "accept":
                self._accept(tx, job, _outcome(supporters[0]), method="quorum", audited=False)
                return
            if next_step == "audit":
                self._send_to_review(tx, job_id, "audit")
                return
            needed, audit_welcome = 1, job["referee_errors"] < MAX_REFEREE_ERRORS
        if isinstance(policy, CertificatePolicy):
            needed = 1  # one claim at a time: the first valid one ends the job
        if len(votes) + needed > limit:
            self._send_to_review(tx, job_id, "stuck")
            return
        active = tx.execute("SELECT count(*) FROM leases WHERE job = ? AND state = 'active'", (job_id,)).fetchone()[0]
        tx.execute(
            "UPDATE jobs SET wanted = ?, votes = ?, review = ?, changed_at = ? WHERE id = ?",
            (max(needed - active, 0), len(votes), "audit" if audit_welcome else None, self.now(), job_id),
        )

    def _is_established(self, vote: sqlite3.Row) -> bool:
        return bool(vote["approved"]) or vote["accepted"] >= self.config.probation

    def _confidence(
        self, tx: sqlite3.Connection, job: sqlite3.Row, supporters: list[sqlite3.Row], *, spare: int
    ) -> Literal["accept", "audit", "another"]:
        """Whether agreement among these volunteers is enough."""
        referee_can = job["referee_errors"] < MAX_REFEREE_ERRORS
        # If the answer is already public, agreeing with it proves only that one can read.
        published = tx.execute(
            "SELECT EXISTS (SELECT 1 FROM jobs WHERE core_key = ? AND id != ? AND receipt IS NOT NULL)",
            (job["core_key"], job["id"]),
        ).fetchone()[0]
        if published and referee_can:
            return "audit"
        networks = {vote["network"] for vote in supporters}
        same_place = len(supporters) > 1 and len(networks) == 1 and networks != {""}
        if any(self._is_established(vote) for vote in supporters) and not same_place and not published:
            return "accept"
        # Newcomers only, or one household. Check at once if this machine has nothing better to do; otherwise do not make
        # everybody wait for it, and ask for one more opinion instead. The audit is then done later.
        in_review = tx.execute("SELECT count(*) FROM jobs WHERE state = 'review'").fetchone()[0]
        if referee_can and in_review < self.config.referee_cores:
            return "audit"
        return "accept" if spare >= 1 else "another"

    def _audit_priority(self, supporters: list[sqlite3.Row]) -> float:
        """Probability of re-executing an accepted result. 1 or more means always.

        High for volunteers with little history, and for tasks drawn from a small pool, where two colluding volunteers
        are likely to meet. Falls to ``audit_rate`` for established volunteers in a busy hub.
        """
        if self.config.audit_rate == 0:
            return 0.0
        if any(vote["approved"] for vote in supporters):
            newcomer = 0.0
        else:
            newcomer = self.config.probation / max(1, *(vote["accepted"] for vote in supporters))
        exposure = EXPOSED_POOL / max(1, min(vote["pool"] for vote in supporters))
        return max(self.config.audit_rate, newcomer, exposure)

    def _send_to_review(self, tx: sqlite3.Connection, job: int, reason: ReviewKind) -> None:
        tx.execute(
            "UPDATE jobs SET state = 'review', review = ?, wanted = 0, changed_at = ? WHERE id = ?",
            (reason, self.now(), job),
        )

    def _accept(
        self,
        tx: sqlite3.Connection,
        job: sqlite3.Row,
        outcome: Outcome,
        *,
        method: Literal["quorum", "certificate", "audit"],
        audited: bool,
        claim: int | None = None,
        challenge: str | None = None,
    ) -> None:
        """Make ``outcome`` the job's result, write the receipt, settle every vote and move the runs along."""
        key, now = outcome.digest, self.now()
        votes = tx.execute(
            "SELECT v.*, w.accepted, w.approved, l.pool FROM votes v JOIN workers w ON w.id = v.worker "
            "JOIN leases l ON l.id = v.lease WHERE v.job = ? AND v.verdict IN ('pending', 'refuted') ORDER BY v.id",
            (job["id"],),
        ).fetchall()
        supporters, dissenters = [], []
        for vote in votes:
            if claim is not None:
                agrees = vote["id"] == claim
                # Under a certificate only a refuted claim is wrong. An honest failure or an unchecked claim is not.
                disagrees = vote["verdict"] == "refuted"
            else:
                agrees = vote["verdict"] == "pending" and vote["outcome_key"] == key
                disagrees = not agrees and (job["mode"] == "quorum" or vote["verdict"] == "refuted")
            verdict = "accepted" if agrees else "rejected" if disagrees else "void"
            tx.execute("UPDATE votes SET verdict = ? WHERE id = ?", (verdict, vote["id"]))
            if agrees:
                supporters.append(vote)
            elif disagrees:
                dissenters.append(vote)

        index = self.log.append(
            tx,
            AcceptEntry(
                unit=_unit(job),
                policy=_policy(job),
                outcome=outcome,
                votes=[Vote.from_json(vote["vote"]) for vote in supporters],
                dissent=[Vote.from_json(vote["vote"]) for vote in dissenters],
                challenge=challenge,
                claims=Claims(method=method, audited=audited, accepted_at=int(now)),
            ),
        )
        tx.execute(
            "UPDATE jobs SET state = 'accepted', review = NULL, detail = NULL, wanted = 0, votes = ?, outcome = ?, "
            "receipt = ?, audited = ?, changed_at = ? WHERE id = ?",
            (len(votes), outcome.to_canonical().decode("utf-8"), index, audited, now, job["id"]),
        )
        tx.execute("UPDATE leases SET state = 'revoked' WHERE job = ? AND state = 'active'", (job["id"],))
        for digest in outcome.outputs.values():
            self._publish_blob(tx, digest)
        for vote in supporters:
            self._credit(tx, vote["worker"], "accepted", outcome.fuel)
        for vote in dissenters:
            self._credit(tx, vote["worker"], "rejected", 0)
        if supporters and not audited and method == "quorum":
            self._maybe_queue_audit(tx, job["id"], self._audit_priority(supporters))
        self._job_settled(tx, job["id"])

    def _maybe_queue_audit(self, tx: sqlite3.Connection, job: int, priority: float) -> None:
        if priority < 1:
            queued = tx.execute("SELECT count(*) FROM audits").fetchone()[0]
            if self._random.random() >= priority or queued >= AUDIT_QUEUE_LIMIT:
                return
        tx.execute(
            "INSERT INTO audits (job, priority, not_before) VALUES (?, ?, ?) "
            "ON CONFLICT (job) DO UPDATE SET priority = max(priority, excluded.priority)",
            (job, priority, self.now()),
        )

    def _fail(self, tx: sqlite3.Connection, job: int, detail: str) -> None:
        """Give up on a job. Its votes are void: nobody knows who was right."""
        tx.execute(
            "UPDATE jobs SET state = 'failed', review = NULL, wanted = 0, detail = ?, changed_at = ? WHERE id = ?",
            (detail, self.now(), job),
        )
        tx.execute("UPDATE votes SET verdict = 'void' WHERE job = ? AND verdict IN ('pending', 'refuted')", (job,))
        tx.execute("UPDATE leases SET state = 'revoked' WHERE job = ? AND state = 'active'", (job,))
        self._job_settled(tx, job)

    def _credit(self, tx: sqlite3.Connection, worker: str, verdict: str, fuel: int) -> None:
        if verdict == "accepted":
            tx.execute("UPDATE workers SET accepted = accepted + 1, fuel = fuel + ? WHERE id = ?", (fuel, worker))
        elif verdict == "rejected":
            tx.execute("UPDATE workers SET rejected = rejected + 1 WHERE id = ?", (worker,))
            row = tx.execute("SELECT accepted, rejected FROM workers WHERE id = ?", (worker,)).fetchone()
            if row["rejected"] >= max(MIN_STRIKES, row["accepted"] / 100):
                self._suspend(
                    tx,
                    worker,
                    f"{row['rejected']} results did not match. This can be faulty memory or an overclocked processor: "
                    "run `csci doctor`, then ask the operator to reinstate you",
                )

    def _publish_blob(self, tx: sqlite3.Connection, digest: str) -> None:
        tx.execute("INSERT OR IGNORE INTO public_blobs (digest, size) VALUES (?, ?)", (digest, self.blobs.size(digest)))

    # --- trust -----------------------------------------------------------------------------------------

    def _suspend(self, tx: sqlite3.Connection, worker: str, reason: str) -> None:
        changed = tx.execute(
            "UPDATE workers SET status = 'suspended', status_reason = ? WHERE id = ? AND status = 'active'",
            (reason, worker),
        ).rowcount
        if not changed:
            return
        tx.execute("UPDATE leases SET state = 'revoked' WHERE worker = ? AND state = 'active'", (worker,))
        undecided = [
            row["job"]
            for row in tx.execute(
                "SELECT job FROM votes WHERE worker = ? AND verdict IN ('pending', 'refuted') "
                "UNION SELECT job FROM leases WHERE worker = ? AND state = 'revoked'",
                (worker, worker),
            )
        ]
        tx.execute(
            "UPDATE votes SET verdict = 'void' WHERE worker = ? AND verdict IN ('pending', 'refuted')", (worker,)
        )
        # Results that rest only on suspended volunteers can no longer be taken on trust.
        doubtful = tx.execute(
            "SELECT DISTINCT v.job FROM votes v JOIN jobs j ON j.id = v.job WHERE v.worker = ? AND v.verdict = 'accepted' "
            "AND j.state = 'accepted' AND j.audited = 0 AND j.mode = 'quorum' AND NOT EXISTS "
            "(SELECT 1 FROM votes o JOIN workers w ON w.id = o.worker "
            " WHERE o.job = v.job AND o.verdict = 'accepted' AND w.status = 'active')",
            (worker,),
        ).fetchall()
        for row in doubtful:
            self._maybe_queue_audit(tx, row["job"], 2.0)
        for job in undecided:
            row = self._job(tx, job)
            if row["state"] == "review" and row["review"] == "check":
                self._reopen(tx, job)  # the claim that was to be checked may be gone
            else:
                self._evaluate(tx, job)

    def suspend(self, worker: str, reason: str) -> None:
        with self.db.write() as tx:
            self._known_worker(tx, worker)
            self._suspend(tx, worker, reason)

    def reinstate(self, worker: str) -> None:
        with self.db.write() as tx:
            self._known_worker(tx, worker)
            tx.execute(
                "UPDATE workers SET status = 'active', status_reason = NULL, rejected = 0 WHERE id = ?", (worker,)
            )

    def approve(self, worker: str, approved: bool = True) -> None:
        with self.db.write() as tx:
            self._known_worker(tx, worker)
            tx.execute("UPDATE workers SET approved = ? WHERE id = ?", (approved, worker))

    def _known_worker(self, tx: sqlite3.Connection, worker: str) -> None:
        if row_or_none(tx.execute("SELECT id FROM workers WHERE id = ?", (worker,))) is None:
            raise NotFound(f"no volunteer {worker}")

    # --- referee ---------------------------------------------------------------------------------------

    def next_review(self, busy: Iterable[int] = ()) -> Review | None:
        """The most urgent thing for this machine to execute, skipping jobs it is already working on."""
        skip = set(busy)
        self._volunteer_for_audit()
        with self.db.read() as tx:
            order = "CASE review WHEN 'check' THEN 0 WHEN 'stuck' THEN 1 ELSE 2 END, changed_at, id"
            for job in tx.execute(f"SELECT * FROM jobs WHERE state = 'review' ORDER BY {order}"):
                if job["id"] in skip:
                    continue
                claims = [
                    Claim(vote["id"], _outcome(vote))
                    for vote in tx.execute(
                        "SELECT * FROM votes WHERE job = ? AND verdict = 'pending' ORDER BY id", (job["id"],)
                    )
                ]
                usable = tuple(claim for claim in claims if claim.outcome.status == "ok")
                return Review(job["id"], job["review"], _unit(job), _policy(job), usable)
            for row in tx.execute(
                "SELECT job FROM audits WHERE not_before <= ? ORDER BY priority DESC, not_before", (self.now(),)
            ):
                if row["job"] not in skip:
                    job = self._job(tx, row["job"])
                    return Review(job["id"], "background", _unit(job), _policy(job), ())
        return None

    def _volunteer_for_audit(self) -> None:
        """If nothing is waiting for the referee, take on a job that has its votes but still wants another opinion."""
        with self.db.write() as tx:
            if row_or_none(tx.execute("SELECT 1 FROM jobs WHERE state = 'review' LIMIT 1")) is not None:
                return
            row = row_or_none(
                tx.execute(
                    "SELECT id FROM jobs j WHERE state = 'open' AND review = 'audit' AND NOT EXISTS "
                    "(SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active') ORDER BY height DESC, id LIMIT 1"
                )
            )
            if row is not None:
                self._send_to_review(tx, row["id"], "audit")

    def claim_checked(self, review: Review, claim: Claim, *, valid: bool, challenge: str) -> None:
        """Record what the checker said about a certificate claim."""
        with self.db.write() as tx:
            job = self._job(tx, review.job)
            vote = tx.execute("SELECT * FROM votes WHERE id = ?", (claim.vote,)).fetchone()
            if job["state"] != "review" or job["review"] != "check" or vote["verdict"] != "pending":
                return  # cancelled, or the volunteer was suspended, while the checker ran
            if valid:
                self._accept(
                    tx, job, claim.outcome, method="certificate", audited=False, claim=claim.vote, challenge=challenge
                )
                return
            tx.execute("UPDATE votes SET verdict = 'refuted' WHERE id = ?", (claim.vote,))
            self._reopen(tx, review.job)

    def contradicts_volunteers(self, review: Review, outcome: Outcome) -> bool:
        """Whether recording this outcome would declare somebody's result wrong."""
        with self.db.read() as tx:
            if review.kind == "background":
                job = self._job(tx, review.job)
                return Outcome.from_wire(parse_json(job["outcome"])).digest != outcome.digest
            others = "SELECT 1 FROM votes WHERE job = ? AND verdict = 'pending' AND outcome_key != ? LIMIT 1"
            return row_or_none(tx.execute(others, (review.job, outcome.digest))) is not None

    def undecidable(self, review: Review, detail: str) -> None:
        """The task itself is broken: even an honest execution cannot satisfy its policy."""
        with self.db.write() as tx:
            if self._job(tx, review.job)["state"] == "review":
                self._fail(tx, review.job, detail)

    def unit_executed(self, review: Review, outcome: Outcome) -> None:
        """Record what this machine got when it ran the unit itself. Its word is final.

        ``outcome`` must have been reproduced: the referee runs a unit twice before contradicting anybody.
        """
        with self.db.write() as tx:
            job = self._job(tx, review.job)
            if review.kind == "background":
                self._background_audit_done(tx, job, outcome)
                return
            if job["state"] != "review":
                return
            supporters = [
                vote
                for vote in tx.execute("SELECT * FROM votes WHERE job = ? AND verdict = 'pending'", (job["id"],))
                if vote["outcome_key"] == outcome.digest
            ]
            wrong = self._agreed_on_something_else(tx, job["id"], outcome.digest, "pending")
            policy = _policy(job)
            quorum = policy.quorum if isinstance(policy, QuorumPolicy) else 2
            method: Literal["quorum", "audit"] = "quorum" if len(supporters) >= quorum else "audit"
            self._accept(tx, job, outcome, method=method, audited=True)
            self._suspend_colluders(tx, wrong)

    def _agreed_on_something_else(
        self, tx: sqlite3.Connection, job: int, truth: str, verdict: Literal["pending", "accepted"]
    ) -> list[str]:
        """Volunteers who returned the same wrong outcome as somebody else.

        Hardware faults do not agree with each other. Two identical wrong answers mean collusion, or a runtime bug that
        breaks determinism; either way nobody involved can be relied on until the operator has looked.
        """
        rows = tx.execute(
            "SELECT worker, outcome_key FROM votes WHERE job = ? AND verdict = ? AND outcome_key != ?",
            (job, verdict, truth),
        ).fetchall()
        shared = {key for key, count in Counter(row["outcome_key"] for row in rows).items() if count > 1}
        return [row["worker"] for row in rows if row["outcome_key"] in shared]

    def _suspend_colluders(self, tx: sqlite3.Connection, workers: list[str]) -> None:
        for worker in workers:
            self._suspend(tx, worker, "returned the same wrong result as another volunteer")

    def _background_audit_done(self, tx: sqlite3.Connection, job: sqlite3.Row, outcome: Outcome) -> None:
        tx.execute("DELETE FROM audits WHERE job = ?", (job["id"],))
        if job["state"] != "accepted" or job["audited"]:
            return
        accepted = Outcome.from_wire(parse_json(job["outcome"]))
        if accepted.digest == outcome.digest:
            self.log.append(tx, AuditEntry(index=job["receipt"], audited_at=int(self.now())))
            tx.execute("UPDATE jobs SET audited = 1 WHERE id = ?", (job["id"],))
        else:
            self._retract(tx, job, accepted, outcome)

    def review_failed(self, review: Review, reason: str) -> None:
        """This machine could not execute the unit or the checker."""
        with self.db.write() as tx:
            job = self._job(tx, review.job)
            if review.kind == "background":
                tx.execute(
                    "UPDATE audits SET not_before = ? WHERE job = ?", (self.now() + AUDIT_RETRY_SECONDS, review.job)
                )
                return
            if job["state"] != "review":
                return
            errors = job["referee_errors"] + 1
            tx.execute(
                "UPDATE jobs SET referee_errors = ?, changed_at = ? WHERE id = ?", (errors, self.now(), review.job)
            )
            if errors < MAX_REFEREE_ERRORS:
                return  # stays in review and is tried again
            if review.kind == "audit":
                self._reopen(tx, review.job)  # decide without this machine: one vote more than usual
            else:
                self._fail(
                    tx, review.job, _printable(f"could not be decided, and the hub cannot run it either: {reason}")
                )

    def _reopen(self, tx: sqlite3.Connection, job: int) -> None:
        tx.execute("UPDATE jobs SET state = 'open', review = NULL WHERE id = ?", (job,))
        self._evaluate(tx, job)

    def _retract(self, tx: sqlite3.Connection, job: sqlite3.Row, wrong: Outcome, right: Outcome) -> None:
        """An accepted result was wrong. Say so in the log, record the right one, and redo whatever was built on it."""
        now = self.now()
        self.log.append(
            tx,
            RetractEntry(
                index=job["receipt"],
                outcome=right,
                reason="re-executing the task on the hub gave a different result",
                retracted_at=int(now),
            ),
        )
        colluders = self._agreed_on_something_else(tx, job["id"], right.digest, "accepted")
        for vote in tx.execute("SELECT * FROM votes WHERE job = ? AND verdict = 'accepted'", (job["id"],)).fetchall():
            tx.execute("UPDATE votes SET verdict = 'rejected' WHERE id = ?", (vote["id"],))
            tx.execute(
                "UPDATE workers SET accepted = accepted - 1, fuel = fuel - ? WHERE id = ?", (wrong.fuel, vote["worker"])
            )
            self._credit(tx, vote["worker"], "rejected", 0)
        # Volunteers who had it right and were outvoted.
        for vote in tx.execute("SELECT * FROM votes WHERE job = ? AND verdict = 'rejected'", (job["id"],)).fetchall():
            if vote["outcome_key"] == right.digest:
                tx.execute("UPDATE votes SET verdict = 'accepted' WHERE id = ?", (vote["id"],))
                tx.execute("UPDATE workers SET rejected = max(rejected - 1, 0) WHERE id = ?", (vote["worker"],))
                self._credit(tx, vote["worker"], "accepted", right.fuel)

        index = self.log.append(
            tx,
            AcceptEntry(
                unit=_unit(job),
                policy=_policy(job),
                outcome=right,
                votes=[
                    Vote.from_json(vote["vote"])
                    for vote in tx.execute(
                        "SELECT vote FROM votes WHERE job = ? AND verdict = 'accepted'", (job["id"],)
                    )
                ],
                dissent=[],
                claims=Claims(method="audit", audited=True, accepted_at=int(now)),
            ),
        )
        for digest in right.outputs.values():
            self._publish_blob(tx, digest)
        tx.execute(
            "UPDATE jobs SET outcome = ?, receipt = ?, audited = 1, changed_at = ? WHERE id = ?",
            (right.to_canonical().decode("utf-8"), index, now, job["id"]),
        )
        runs = tx.execute(
            "SELECT DISTINCT r.id, r.state FROM nodes n JOIN runs r ON r.id = n.run WHERE n.job = ? "
            "AND r.state IN ('running', 'succeeded', 'failed')",
            (job["id"],),
        ).fetchall()
        for run in runs:
            if run["state"] == "running":
                self._redo(tx, run["id"], job["id"], right)
            else:
                # People may already rely on it. Leave the record as it is, clearly marked. Submitting the same graph
                # again recomputes only what is affected.
                detail = f"log entry {job['receipt']} was wrong and has been retracted; submit the graph again"
                tx.execute("UPDATE runs SET state = 'retracted', detail = ? WHERE id = ?", (detail, run["id"]))
        self._suspend_colluders(tx, colluders)

    def _redo(self, tx: sqlite3.Connection, run: str, job: int, outcome: Outcome) -> None:
        """Replace a job's outcome in an unfinished run and start over everything downstream of it.

        Cheaper than it sounds: a downstream task whose inputs turn out unchanged is the same unit, so its known result
        is picked up again immediately.
        """
        nodes = [r["seq"] for r in tx.execute("SELECT seq FROM nodes WHERE run = ? AND job = ?", (run, job))]
        downstream: set[int] = set()
        queue = deque(nodes)
        while queue:
            for child in tx.execute("SELECT child FROM edges WHERE run = ? AND parent = ?", (run, queue.popleft())):
                if child["child"] not in downstream:
                    downstream.add(child["child"])
                    queue.append(child["child"])
        abandoned = set()
        for seq in downstream:
            row = tx.execute("SELECT state, job FROM nodes WHERE run = ? AND seq = ?", (run, seq)).fetchone()
            if row["state"] == "scheduled":
                abandoned.add(row["job"])
            tx.execute(
                "UPDATE nodes SET state = 'waiting', job = NULL, detail = NULL WHERE run = ? AND seq = ?", (run, seq)
            )
        for seq in [*nodes, *downstream]:
            tx.execute(
                "UPDATE nodes SET waiting = (SELECT count(*) FROM edges e JOIN nodes p ON p.run = e.run AND p.seq = e.parent "
                "WHERE e.run = nodes.run AND e.child = nodes.seq AND p.state != 'done') WHERE run = ? AND seq = ?",
                (run, seq),
            )
        # A task that also needs something that failed for good stays out of reach. Sequence numbers are topological.
        for seq in sorted(downstream):
            broken = row_or_none(
                tx.execute(
                    "SELECT p.id FROM edges e JOIN nodes p ON p.run = e.run AND p.seq = e.parent "
                    "WHERE e.run = ? AND e.child = ? AND p.state IN ('failed', 'skipped') LIMIT 1",
                    (run, seq),
                )
            )
            if broken is not None:
                tx.execute(
                    "UPDATE nodes SET state = 'skipped', detail = ? WHERE run = ? AND seq = ?",
                    (f"needs {broken['id']}", run, seq),
                )
        ready: list[int] = []
        for seq in nodes:
            # Put the node back to where it was just before the wrong outcome arrived, then deliver the right one.
            tx.execute("UPDATE nodes SET state = 'scheduled' WHERE run = ? AND seq = ?", (run, seq))
            tx.execute(
                "UPDATE nodes SET waiting = waiting + 1 WHERE run = ? AND seq IN "
                "(SELECT child FROM edges WHERE run = ? AND parent = ?)",
                (run, run, seq),
            )
            ready += self._complete_node(tx, run, seq, outcome)
        for unneeded in abandoned:
            self._cancel_if_unneeded(tx, unneeded)
        self._schedule(tx, run, ready)

    # --- runs ------------------------------------------------------------------------------------------

    def authorize(self, submitter: str, note: str) -> None:
        with self.db.write() as tx:
            tx.execute(
                "INSERT INTO submitters (id, note, created_at) VALUES (?, ?, ?) "
                "ON CONFLICT (id) DO UPDATE SET note = excluded.note",
                (submitter, note, self.now()),
            )

    def revoke(self, submitter: str) -> None:
        with self.db.write() as tx:
            if tx.execute("DELETE FROM submitters WHERE id = ?", (submitter,)).rowcount == 0:
                raise NotFound(f"{submitter} is not authorized here")

    def check_submitter(self, identity: str) -> None:
        with self.db.read() as tx:
            if row_or_none(tx.execute("SELECT id FROM submitters WHERE id = ?", (identity,))) is None:
                raise Forbidden(
                    f"{identity} may not submit to this hub; its operator can allow it with `csci hub authorize {identity}`"
                )

    def submit(self, submitter: str, manifest: Manifest, signature: str) -> str:
        """Register a computation and start handing it out."""
        self.check_submitter(submitter)
        now = self.now()
        with self.db.read() as tx:
            sequence = tx.execute("SELECT coalesce(max(seq), 0) + 1 FROM runs").fetchone()[0]
        run = f"{manifest.name[:40]}-{sequence}"
        submission = Submission(hub=self.id, manifest=manifest.digest)
        entry = RunEntry(
            run=run, submission=submission, submitter=submitter, signature=signature, submitted_at=int(now)
        )
        if not entry.is_valid():
            raise Forbidden("the submission is not signed for this manifest and this hub")
        graph = self._acceptable(manifest)
        stored = self.blobs.put(manifest.to_canonical())
        with self.db.write() as tx:
            for digest in {stored, *manifest.blobs()}:
                self._publish_blob(tx, digest)
            position = {node: index for index, node in enumerate(graph.order)}
            tx.execute(
                "INSERT INTO runs (id, seq, name, title, manifest, submitter, state, log_index, total, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?)",
                (
                    run,
                    sequence,
                    manifest.name,
                    manifest.title,
                    stored,
                    submitter,
                    self.log.append(tx, entry),  # before any result exists, so nobody can publish only what worked
                    len(graph.order),
                    now,
                ),
            )
            tx.executemany(
                "INSERT INTO nodes (run, seq, id, spec, height, waiting, state) VALUES (?, ?, ?, ?, ?, ?, 'waiting')",
                (
                    (
                        run,
                        position[node],
                        node,
                        graph.nodes[node].to_canonical().decode("utf-8"),
                        graph.height[node],
                        len(graph.nodes[node].dependencies()),
                    )
                    for node in graph.order
                ),
            )
            tx.executemany(
                "INSERT INTO edges (run, parent, child) VALUES (?, ?, ?)",
                (
                    (run, position[parent], position[child])
                    for parent in graph.order
                    for child in graph.children[parent]
                ),
            )
            roots = [position[node] for node in graph.order if not graph.nodes[node].dependencies()]
            self._schedule(tx, run, roots)
        return run

    def _acceptable(self, manifest: Manifest) -> Plan:
        """Everything that can be known to go wrong is refused here and not hours later."""
        try:
            graph = plan(manifest)
        except GraphError as exc:
            raise HubError(str(exc)) from exc
        if manifest.runtime != RUNTIME_ID:
            raise HubError(f"the graph targets runtime {manifest.runtime}, this hub runs {RUNTIME_ID}")
        missing = sorted(digest for digest in manifest.blobs() if digest not in self.blobs)
        if missing:
            raise Conflict(f"{len(missing)} files have not been uploaded yet, starting with {missing[0]}")
        for info in manifest.kernels.values():
            if self.blobs.size(info.digest) > self.config.max_kernel_bytes:
                raise HubError(f"kernel {info.digest} is larger than this hub's {self.config.max_kernel_bytes} bytes")
        ceiling = self.config.referee_memory_bytes
        for node in manifest.nodes:
            memory = node.limits.memory_bytes
            if isinstance(node.policy, CertificatePolicy):
                memory = max(memory, node.policy.checker.limits.memory_bytes)
            if memory > ceiling:
                raise HubError(f"task {node.id!r} may use {memory} bytes of memory; this hub can only check {ceiling}")
        return graph

    def _schedule(self, tx: sqlite3.Connection, run: str, ready: Iterable[int]) -> None:
        """Turn nodes whose inputs are known into jobs. Results that are already known complete at once."""
        queue = deque(ready)
        while queue:
            seq = queue.popleft()
            row = tx.execute("SELECT * FROM nodes WHERE run = ? AND seq = ?", (run, seq)).fetchone()
            if row["state"] != "waiting":
                continue
            node = Node.from_json(row["spec"])
            try:
                unit = resolve(node, RUNTIME_ID, self._upstream(tx, run, seq))
            except MissingOutput as exc:
                self._fail_node(tx, run, seq, str(exc))
                continue
            job, outcome = self._find_or_create_job(tx, unit, node.policy, row["height"])
            tx.execute("UPDATE nodes SET state = 'scheduled', job = ? WHERE run = ? AND seq = ?", (job, run, seq))
            if outcome is not None:
                queue.extend(self._complete_node(tx, run, seq, outcome))
        self._finish_run_if_done(tx, run)

    def _upstream(self, tx: sqlite3.Connection, run: str, seq: int) -> dict[str, Outcome]:
        rows = tx.execute(
            "SELECT n.id, j.outcome FROM edges e JOIN nodes n ON n.run = e.run AND n.seq = e.parent "
            "JOIN jobs j ON j.id = n.job WHERE e.run = ? AND e.child = ?",
            (run, seq),
        )
        return {row["id"]: Outcome.from_wire(parse_json(row["outcome"])) for row in rows}

    def _find_or_create_job(
        self, tx: sqlite3.Connection, unit: Unit, policy: QuorumPolicy | CertificatePolicy, height: int
    ) -> tuple[int, Outcome | None]:
        """The job for this work, and its outcome if it is already known."""
        unit_key, core_key, policy_key, now = unit.key, unit.core_key, policy_digest(policy), self.now()
        row = row_or_none(
            tx.execute("SELECT * FROM jobs WHERE unit_key = ? AND policy_key = ?", (unit_key, policy_key))
        )
        if row is not None:
            job = int(row["id"])
            if row["state"] == "accepted":
                return job, Outcome.from_wire(parse_json(row["outcome"]))
            tx.execute("UPDATE jobs SET height = max(height, ?) WHERE id = ?", (height, job))
            if row["state"] in ("failed", "cancelled"):
                # Votes of a cancelled job are still good. Those of a job that could not be decided would only lead to the
                # same dead end again.
                self._forget_votes(tx, job, only_incomplete=row["state"] == "cancelled")
                tx.execute("UPDATE jobs SET referee_errors = 0, detail = NULL WHERE id = ?", (job,))
                self._reopen(tx, job)
                row = self._job(tx, job)
                if row["state"] == "accepted":
                    return job, Outcome.from_wire(parse_json(row["outcome"]))
            return job, None
        for known in tx.execute(
            "SELECT * FROM jobs WHERE core_key = ? AND policy_key = ? AND state = 'accepted' ORDER BY id",
            (core_key, policy_key),
        ):
            outcome = Outcome.from_wire(parse_json(known["outcome"]))
            if self._fits(tx, outcome, unit):
                return known["id"], outcome
        cursor = tx.execute(
            "INSERT INTO jobs (unit_key, core_key, policy_key, unit, policy, mode, memory_bytes, height, state, wanted, "
            "created_at, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', 0, ?, ?)",
            (
                unit_key,
                core_key,
                policy_key,
                unit.to_canonical().decode("utf-8"),
                policy.to_canonical().decode("utf-8"),
                policy.mode,
                unit.limits.memory_bytes,
                height,
                now,
                now,
            ),
        )
        job = int(cursor.lastrowid or 0)
        self._evaluate(tx, job)
        return job, None

    def _forget_votes(self, tx: sqlite3.Connection, job: int, *, only_incomplete: bool) -> None:
        """Clear a job's history so that everybody may work on it again."""
        for vote in tx.execute("SELECT * FROM votes WHERE job = ?", (job,)).fetchall():
            if only_incomplete and all(digest in self.blobs for digest in _outcome(vote).outputs.values()):
                continue
            tx.execute("DELETE FROM votes WHERE id = ?", (vote["id"],))
        tx.execute("DELETE FROM uploads WHERE lease IN (SELECT id FROM leases WHERE job = ?)", (job,))
        tx.execute(
            "UPDATE leases SET state = 'revoked' WHERE job = :job AND id NOT IN (SELECT lease FROM votes WHERE job = :job)",
            {"job": job},
        )

    def _fits(self, tx: sqlite3.Connection, outcome: Outcome, unit: Unit) -> bool:
        """Whether a success obtained under other fuel and output limits would have happened under this unit's too."""
        if outcome.status != "ok" or outcome.fuel > unit.limits.fuel:
            return False
        sizes = [
            tx.execute("SELECT size FROM public_blobs WHERE digest = ?", (digest,)).fetchone()["size"]
            for digest in outcome.outputs.values()
        ]
        return sum(sizes) <= unit.limits.output_bytes

    def _job_settled(self, tx: sqlite3.Connection, job_id: int) -> None:
        """Tell every run that waits for this job."""
        job = self._job(tx, job_id)
        rows = tx.execute(
            "SELECT n.run, n.seq FROM nodes n JOIN runs r ON r.id = n.run "
            "WHERE n.job = ? AND n.state = 'scheduled' AND r.state = 'running'",
            (job_id,),
        ).fetchall()
        for row in rows:
            if job["state"] == "accepted":
                outcome = Outcome.from_wire(parse_json(job["outcome"]))
                self._schedule(tx, row["run"], self._complete_node(tx, row["run"], row["seq"], outcome))
            else:
                self._fail_node(tx, row["run"], row["seq"], job["detail"])
                self._finish_run_if_done(tx, row["run"])

    def _complete_node(self, tx: sqlite3.Connection, run: str, seq: int, outcome: Outcome) -> list[int]:
        """Mark a node done and return the children that became ready."""
        if outcome.status != "ok":
            reason = f"exit status {outcome.exit_code}" if outcome.reason == "exit" else outcome.reason
            self._fail_node(tx, run, seq, f"the kernel failed: {reason}")
            return []
        tx.execute("UPDATE nodes SET state = 'done', detail = NULL WHERE run = ? AND seq = ?", (run, seq))
        children = "SELECT child FROM edges WHERE run = :run AND parent = :seq"
        bind = {"run": run, "seq": seq}
        tx.execute(f"UPDATE nodes SET waiting = waiting - 1 WHERE run = :run AND seq IN ({children})", bind)
        ready = tx.execute(
            f"SELECT seq FROM nodes WHERE run = :run AND seq IN ({children}) AND waiting = 0 AND state = 'waiting' "
            "ORDER BY seq",
            bind,
        )
        return [row["seq"] for row in ready]

    def _fail_node(self, tx: sqlite3.Connection, run: str, seq: int, detail: str) -> None:
        """Mark a node failed and skip everything downstream. Unrelated branches carry on."""
        tx.execute("UPDATE nodes SET state = 'failed', detail = ? WHERE run = ? AND seq = ?", (detail, run, seq))
        name = tx.execute("SELECT id FROM nodes WHERE run = ? AND seq = ?", (run, seq)).fetchone()["id"]
        queue = deque([seq])
        while queue:
            children = tx.execute(
                "SELECT n.seq FROM edges e JOIN nodes n ON n.run = e.run AND n.seq = e.child "
                "WHERE e.run = ? AND e.parent = ? AND n.state = 'waiting'",
                (run, queue.popleft()),
            ).fetchall()
            for child in children:
                tx.execute(
                    "UPDATE nodes SET state = 'skipped', detail = ? WHERE run = ? AND seq = ?",
                    (f"needs {name}", run, child["seq"]),
                )
                queue.append(child["seq"])

    def _finish_run_if_done(self, tx: sqlite3.Connection, run: str) -> None:
        unfinished = "SELECT 1 FROM nodes WHERE run = ? AND state IN ('waiting', 'scheduled') LIMIT 1"
        if row_or_none(tx.execute(unfinished, (run,))) is not None:
            return
        broken = tx.execute(
            "SELECT count(*) FROM nodes WHERE run = ? AND state IN ('failed', 'skipped')", (run,)
        ).fetchone()[0]
        state, detail = ("failed", f"{broken} tasks failed or were skipped") if broken else ("succeeded", None)
        tx.execute(
            "UPDATE runs SET state = ?, detail = ?, finished_at = ? WHERE id = ? AND state = 'running'",
            (state, detail, self.now(), run),
        )

    def cancel(self, run: str, submitter: str | None = None) -> None:
        """Stop a run. With ``submitter``, only if it is theirs."""
        with self.db.write() as tx:
            row = row_or_none(tx.execute("SELECT * FROM runs WHERE id = ?", (run,)))
            if row is None:
                raise NotFound(f"no run {run}")
            if submitter is not None and row["submitter"] != submitter:
                raise Forbidden("this run was submitted by somebody else")
            if row["state"] != "running":
                raise Conflict(f"this run has already {row['state']}")
            self._stop_run(tx, run, "cancelled", None)

    def _stop_run(self, tx: sqlite3.Connection, run: str, state: str, detail: str | None) -> None:
        jobs = [
            row["job"]
            for row in tx.execute("SELECT DISTINCT job FROM nodes WHERE run = ? AND state = 'scheduled'", (run,))
        ]
        tx.execute("UPDATE nodes SET state = 'cancelled' WHERE run = ? AND state IN ('waiting', 'scheduled')", (run,))
        tx.execute(
            "UPDATE runs SET state = ?, detail = ?, finished_at = coalesce(finished_at, ?) WHERE id = ?",
            (state, detail, self.now(), run),
        )
        for job in jobs:
            self._cancel_if_unneeded(tx, job)

    def _cancel_if_unneeded(self, tx: sqlite3.Connection, job: int) -> None:
        """Stop work on a job no run is waiting for any more."""
        if row_or_none(tx.execute("SELECT 1 FROM nodes WHERE job = ? AND state = 'scheduled' LIMIT 1", (job,))) is None:
            changed = tx.execute(
                "UPDATE jobs SET state = 'cancelled', review = NULL, wanted = 0, changed_at = ? "
                "WHERE id = ? AND state IN ('open', 'review')",
                (self.now(), job),
            ).rowcount
            if changed:
                tx.execute("UPDATE leases SET state = 'revoked' WHERE job = ? AND state = 'active'", (job,))

    # --- housekeeping ----------------------------------------------------------------------------------

    def tick(self) -> None:
        """Expire leases, hand starving jobs to the referee, forget old nonces. Call every few seconds."""
        now = self.now()
        with self.db.write() as tx:
            tx.execute("DELETE FROM nonces WHERE expires_at < ?", (int(now),))
            expired = tx.execute(
                "SELECT id, job FROM leases WHERE state = 'active' AND (expires_at < ? OR issued_at < ?)",
                (now, now - self.config.max_lease_seconds),
            ).fetchall()
            for row in expired:
                tx.execute("UPDATE leases SET state = 'expired' WHERE id = ?", (row["id"],))
            for job in {row["job"] for row in expired}:
                self._evaluate(tx, job)
            for job in self._starving(tx):
                self._send_to_review(tx, job, "stuck")

    def _starving(self, tx: sqlite3.Connection) -> list[int]:
        """Jobs somebody already worked on, but that no volunteer who is still around may take."""
        rows = tx.execute(
            "SELECT j.id FROM jobs j WHERE j.state = 'open' AND j.wanted > 0 AND j.changed_at < :quiet "
            "AND EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.state IN ('voted', 'error')) "
            "AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active') "
            "AND NOT EXISTS (SELECT 1 FROM workers w WHERE w.status = 'active' AND w.seen_at > :recent "
            "  AND (w.approved OR :open) AND w.memory_bytes >= j.memory_bytes "
            "  AND NOT EXISTS (SELECT 1 FROM votes v WHERE v.job = j.id AND v.worker = w.id) "
            "  AND (SELECT count(*) FROM leases l WHERE l.job = j.id AND l.worker = w.id AND l.state = 'error') "
            "      < :errors) "
            "ORDER BY j.changed_at LIMIT 100",
            {
                "quiet": self.now() - self.config.starvation_seconds,
                "recent": self.now() - RECENTLY_SEEN_SECONDS,
                "open": self.config.registration == "open",
                "errors": MAX_ERRORS_PER_WORKER,
            },
        )
        return [row["id"] for row in rows]

    def collect_garbage(self) -> int:
        """Delete blobs nobody refers to: outputs of rejected votes, abandoned uploads. Returns how many."""
        deleted, cutoff = 0, self.now() - UNREFERENCED_BLOB_SECONDS
        for digest in list(self.blobs):
            try:
                recent = self.blobs.path(digest).stat().st_mtime > cutoff
            except FileNotFoundError:
                continue
            if recent:
                continue
            with self.db.write() as tx:  # exclusive, so nothing can start referring to the blob meanwhile
                needed = tx.execute(
                    "SELECT EXISTS (SELECT 1 FROM public_blobs WHERE digest = :digest) OR EXISTS "
                    "(SELECT 1 FROM uploads u JOIN leases l ON l.id = u.lease JOIN jobs j ON j.id = l.job "
                    " WHERE u.digest = :digest AND j.state IN ('open', 'review'))",
                    {"digest": digest},
                ).fetchone()[0]
                if not needed:
                    self.blobs.delete(digest)
                    tx.execute("DELETE FROM uploads WHERE digest = ?", (digest,))
                    deleted += 1
        return deleted


def _unit(job: sqlite3.Row) -> Unit:
    return Unit.from_json(job["unit"])


def _policy(job: sqlite3.Row) -> QuorumPolicy | CertificatePolicy:
    return _POLICY.validate_python(parse_json(job["policy"]))


def _outcome(vote: sqlite3.Row) -> Outcome:
    return Outcome.from_json(vote["outcome"])


def _printable(text: str) -> str:
    """Text from strangers, made safe to show in a terminal."""
    return "".join(char if char.isprintable() else " " for char in text)[:500].strip()
