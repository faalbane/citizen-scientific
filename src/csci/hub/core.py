"""The hub's state machine, assembled: volunteers on top of decisions on top of graphs.

Every public method is one transaction. If the process dies, a change has happened completely or not at all.
"""

from __future__ import annotations

import secrets
import shutil
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from typing import Final

from csci import __version__
from csci.canonical import digest_bytes
from csci.hub.db import row_or_none
from csci.hub.decisions import Claim, Decisions, Review
from csci.hub.state import (
    PATIENCE,
    RECENTLY_SEEN_SECONDS,
    Conflict,
    Forbidden,
    Gone,
    HubError,
    Missing,
    NotFound,
    OutOfSpace,
    TooMany,
    clean,
    policy_of,
    unit_of,
)
from csci.model import CertificatePolicy
from csci.protocol import LeaseGrant, LeaseReply, LeaseRequest, RegisterRequest, ReleaseRequest, VoteRequest
from csci.runtime.abi import MAX_OUTPUT_FILES, RUNTIME_ID

ERROR_WORKERS: Final = 3  # computers that failed to run a task before the referee takes over
MAX_ERRORS_PER_WORKER: Final = 2  # attempts at one task by a computer that keeps failing to run it
MAX_PAUSE_SECONDS: Final = 3600.0
LEASE_WINDOW: Final = 256  # tasks to choose from at random, the most urgent ones
WIDE_WINDOW: Final = 2048  # for established volunteers, including others that are just as urgent as the last of these
MAX_GRANT_BYTES: Final = 2**22  # no more tasks in one answer once their descriptions are this long; see csci.client
IDLE_POLLS_PER_SECOND: Final = 20  # what volunteers who find nothing to do may cost this hub together
MAX_NEW_WORKERS_PER_NETWORK: Final = 100  # per day
MAX_NEWCOMER_LEASES_PER_NETWORK: Final = 64  # a classroom, or the volunteers of a whole university
TASKS_PER_ESTABLISHED: Final = 16  # with this many on offer for each of them, there is plenty for newcomers too
CLOCK_JUMP_SECONDS: Final = 30.0
UNREFERENCED_BLOB_SECONDS: Final = 24 * 3600
OLD_LEASE_SECONDS: Final = 3600
FAILURE_COUNTS_SECONDS: Final = 600  # how long somebody who could not run a task counts as working on its computation
_EMPTY_BLOB: Final = digest_bytes(b"")

# A volunteer may not take a task it voted on, holds, turned down, or repeatedly failed to run.
_MAY_TAKE: Final = f"""
    j.memory_bytes <= :memory
    AND NOT EXISTS (SELECT 1 FROM votes v WHERE v.job = j.id AND v.worker = :worker)
    AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.worker = :worker AND l.state IN ('active', 'declined'))
    AND (SELECT count(*) FROM leases l WHERE l.job = j.id AND l.worker = :worker AND l.state = 'error')
        < {MAX_ERRORS_PER_WORKER}
"""


class Hub(Decisions):
    """One hub."""

    _ticked_at: float
    _awake_since: float
    _last_seen: float  # when the last volunteer was here, before this hub was absent
    _active_volunteers: int

    def _prepare(self, tx: sqlite3.Connection) -> None:
        super()._prepare(tx)
        self._refuse_foreign_runtime(tx)
        self._active_volunteers = self._count_active(tx)
        self._ticked_at = self._awake_since = self._last_seen = self.now()
        self._searched_at = 0.0

    def wake_up(self) -> None:
        """Begin to serve, after an absence of any length. Looking at a hub does not need this, and must change nothing."""
        with self.db.write() as tx:
            self._forgive_absence(tx)
        self.resume()

    @staticmethod
    def _refuse_foreign_runtime(tx: sqlite3.Connection) -> None:
        row = row_or_none(
            tx.execute(
                "SELECT run FROM jobs WHERE state IN ('open', 'review') AND json_extract(unit, '$.runtime') != ? LIMIT 1",
                (RUNTIME_ID,),
            )
        )
        if row is not None:
            raise Conflict(
                f"run {row['run']} was started under another runtime than this version's {RUNTIME_ID}. Finish or cancel it "
                "with the csci version that started it, then upgrade."
            )

    def _forgive_absence(self, tx: sqlite3.Connection) -> None:
        """Volunteers kept computing while this hub was down or suspended. They need a while to come back."""
        self._awake_since = self.now()
        last_seen = tx.execute("SELECT max(seen_at) FROM workers").fetchone()[0]
        self._last_seen = min(self._awake_since if last_seen is None else last_seen, self._awake_since)
        deadline = self._awake_since + self.config.lease_seconds
        tx.execute("UPDATE leases SET expires_at = max(expires_at, ?) WHERE state = 'active'", (deadline,))

    def _count_active(self, tx: sqlite3.Connection) -> int:
        since = self.now() - RECENTLY_SEEN_SECONDS
        return int(tx.execute("SELECT count(*) FROM workers WHERE seen_at > ?", (since,)).fetchone()[0])

    # --- volunteers ------------------------------------------------------------------------------------

    def register(self, worker: str, request: RegisterRequest, network: str = "") -> None:
        now = self.now()
        with self.db.write() as tx:
            if row_or_none(tx.execute("SELECT 1 FROM workers WHERE id = ?", (worker,))) is None:
                recent = tx.execute(
                    "SELECT count(*) FROM workers WHERE network = ? AND created_at > ?", (network, now - 86400)
                ).fetchone()[0]
                if recent >= MAX_NEW_WORKERS_PER_NETWORK:
                    raise TooMany("too many new volunteers from this network today; please try again tomorrow")
            tx.execute(
                "INSERT INTO workers (id, name, platform, status, network, created_at, seen_at) "
                "VALUES (?, ?, ?, 'active', ?, ?, ?) ON CONFLICT (id) DO UPDATE SET name = excluded.name, "
                "platform = excluded.platform, network = excluded.network, seen_at = excluded.seen_at",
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
        self.check_disk()
        now = self.now()
        with self.db.write() as tx:
            row = self._worker(tx, worker)
            tx.execute(
                "UPDATE workers SET seen_at = ?, memory_bytes = ?, network = ? WHERE id = ?",
                (now, request.memory_bytes, network, worker),
            )
            if self.config.registration == "approved" and not row["approved"]:
                return LeaseReply(
                    leases=[], retry_after=60, waiting={"waiting for the operator's approval": 1}, drained=False
                )
            if now < row["paused_until"]:
                pause = int(row["paused_until"] - now) + 1
                why = (
                    "tasks keep failing on this computer"
                    if row["errors"]
                    else "you returned very many tasks unfinished"
                )
                return LeaseReply(leases=[], retry_after=pause, waiting={f"paused, because {why}": 1}, drained=False)
            room = min(request.slots, self._allowance(tx, row, network))
            grants = self._grant_work(tx, row, network, request.memory_bytes, room)
            if grants:
                return LeaseReply(leases=grants, retry_after=0, waiting={}, drained=False)
        with self.db.read() as tx:  # counting takes a while when there is much to count; nobody else has to wait for it
            drained = row_or_none(tx.execute("SELECT 1 FROM runs WHERE state = 'running' LIMIT 1")) is None
            if room <= 0 and not self._is_established(row):
                waiting = {"waiting for a turn, because new volunteers start with a few tasks at a time": 1}
            else:
                waiting = self._why_no_work(tx, worker, request.memory_bytes)
        return LeaseReply(leases=[], retry_after=self._come_back_in(drained), waiting=waiting, drained=drained)

    def _come_back_in(self, drained: bool) -> int:
        """Seconds until an idle volunteer should ask again: soon, unless there is a crowd of them."""
        soon = 30 if drained else 5
        return min(max(soon, self._active_volunteers // IDLE_POLLS_PER_SECOND), 600)

    def check_disk(self) -> None:
        """Refuse whatever would need more space while there is still enough to finish what was begun."""
        if shutil.disk_usage(self.root).free < self.config.min_free_bytes:
            raise OutOfSpace("the hub is low on disk space")

    def _allowance(self, tx: sqlite3.Connection, worker: sqlite3.Row, network: str) -> int:
        """How many more tasks this volunteer may hold.

        Holding tasks costs nothing, so without a limit one account could take everything and return nothing. The limit
        grows with accepted results.

        A flood of free accounts must not take the work away from established volunteers. As long as there is plenty for
        them, or there are none of them, everybody may start. Otherwise newcomers share a limited number of places. No network
        may then hold more of them than it leaves free, so that there is always one for somebody else.
        """
        held = tx.execute("SELECT count(*) FROM leases WHERE worker = ? AND state = 'active'", (worker["id"],))
        most = self.config.max_leases_per_worker
        if self._is_established(worker):
            limit = most if worker["approved"] else min(4 + worker["accepted"] // 4, most)
            return int(limit - held.fetchone()[0])
        limit = int(self.config.max_leases_per_newcomer - held.fetchone()[0])
        newcomer = "NOT w.approved AND w.streak < :probation"
        bind = {"probation": self.config.probation, "network": network, "recent": self.now() - RECENTLY_SEEN_SECONDS}
        everywhere, here = tx.execute(
            "SELECT count(*), count(*) FILTER (WHERE l.network = :network) FROM leases l "
            f"JOIN workers w ON w.id = l.worker WHERE l.state = 'active' AND {newcomer}",
            bind,
        ).fetchone()
        established = tx.execute(
            f"SELECT count(*) FROM workers w WHERE w.status = 'active' AND w.seen_at > :recent AND NOT ({newcomer})",
            bind,
        ).fetchone()[0]
        limit = min(limit, MAX_NEWCOMER_LEASES_PER_NETWORK - here)
        plenty = TASKS_PER_ESTABLISHED * max(4, established)
        on_offer = "SELECT 1 FROM jobs INDEXED BY jobs_to_lease WHERE state = 'open' AND wanted > 0 LIMIT ?"
        if not established or tx.execute(f"SELECT count(*) FROM ({on_offer})", (plenty,)).fetchone()[0] == plenty:
            return limit
        free = max(4 * self.config.referee_cores, established) - everywhere
        return min(limit, (free - here + 1) // 2)

    def _grant_work(
        self, tx: sqlite3.Connection, volunteer: sqlite3.Row, network: str, memory: int, room: int
    ) -> list[LeaseGrant]:
        """Pick tasks one by one: from the run with the fewest volunteers, at random within it.

        Random on purpose. If the next task were predictable, two colluding volunteers could ask at the same moment and
        reliably be dealt the same one. Asking for many at the same moment still improves their chances. That is why results
        are audited, however many volunteers agree on them.

        Newcomers choose among fewer tasks, so that they soon meet somebody who confirms their first results. That helps
        nobody to collude, because whatever newcomers agree on is checked anyway.
        """
        grants: list[LeaseGrant] = []
        worker, window = volunteer["id"], WIDE_WINDOW if self._is_established(volunteer) else LEASE_WINDOW
        bind = {"worker": worker, "network": network, "memory": memory, "window": window}
        effort, described = self._effort_per_run(tx), 0
        pools: dict[str, tuple[list[int], list[int]]] = {}
        while len(grants) < room and effort and described < MAX_GRANT_BYTES:
            run = min(effort, key=lambda name: effort[name])
            if run not in pools:
                pools[run] = self._tasks_for(tx, run, bind)
            # A task that another machine on this network works on is acceptable, but only if nothing else is left.
            pool = pools[run][0] or pools[run][1]
            if not pool:
                del effort[run]
                continue
            size, job = len(pool), pool.pop(self._random.randrange(len(pool)))
            grants.append(self._grant(tx, job, size, worker, network))
            size_of = "SELECT length(CAST(unit AS BLOB)) + length(CAST(policy AS BLOB)) FROM jobs WHERE id = ?"
            described += tx.execute(size_of, (job,)).fetchone()[0]
            effort[run] += 1
        if not grants and room > 0:
            straggler = self._straggler(tx, bind)
            if straggler is not None:
                grants.append(self._grant(tx, straggler, 1, worker, network))
        return grants

    def _effort_per_run(self, tx: sqlite3.Connection) -> dict[str, int]:
        """How many volunteers work on each computation.

        One who had to give up counts for a while longer. Tasks that crash at once would otherwise always seem to have the
        fewest volunteers, and one faulty graph would take them all away from everybody else's.
        """
        effort = {row["id"]: 0 for row in tx.execute("SELECT id FROM runs WHERE state = 'running' ORDER BY seq")}
        leases = "SELECT j.run, count(*) AS n FROM leases l JOIN jobs j ON j.id = l.job WHERE"
        query = (
            f"{leases} l.state = 'active' GROUP BY j.run "
            f"UNION ALL {leases} l.state = 'error' AND l.issued_at > ? GROUP BY j.run"
        )
        for row in tx.execute(query, (self.now() - FAILURE_COUNTS_SECONDS,)):
            if row["run"] in effort:
                effort[row["run"]] += row["n"]
        return effort

    @staticmethod
    def _tasks_for(tx: sqlite3.Connection, run: str, bind: Mapping[str, object]) -> tuple[list[int], list[int]]:
        """What this volunteer could do for ``run``: tasks nobody on the same network has to do with, and the others."""
        rows = tx.execute(
            "SELECT j.id, j.height, EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.network = :network "
            "AND l.state IN ('active', 'voted')) AS neighbour FROM jobs j WHERE j.run = :run AND j.state = 'open' "
            f"AND j.wanted > 0 AND {_MAY_TAKE} ORDER BY j.height DESC, j.id LIMIT :window",
            {**bind, "run": run},
        ).fetchall()
        if len(rows) > LEASE_WINDOW:
            last = rows[LEASE_WINDOW - 1]["height"]
            rows = [row for row in rows if row["height"] >= last]
        fresh = [row["id"] for row in rows if not row["neighbour"]]
        return fresh, [row["id"] for row in rows if row["neighbour"]]

    def _straggler(self, tx: sqlite3.Connection, bind: Mapping[str, object]) -> int | None:
        """A task somebody has been holding for suspiciously long.

        Handed out a second time once there is nothing else to do, so nobody can stall a computation by sitting on it.
        """
        row = row_or_none(
            tx.execute(
                "SELECT j.id FROM jobs j INDEXED BY jobs_in_progress WHERE j.state = 'open' AND j.wanted = 0 AND "
                "(SELECT max(l.issued_at) FROM leases l WHERE l.job = j.id AND l.state = 'active') < :now - "
                f"{PATIENCE.format(unit='j.unit')} AND {_MAY_TAKE} ORDER BY j.height DESC, j.id LIMIT 1",
                {**bind, "now": self.now(), **self.patience},
            )
        )
        return None if row is None else int(row["id"])

    def _grant(self, tx: sqlite3.Connection, job: int, pool: int, worker: str, network: str) -> LeaseGrant:
        now, lease = self.now(), secrets.token_hex(16)
        # An expired lease can come back to life, but nobody may hold the same task twice: the second could never vote. The
        # last one may still deliver a result; whatever was before that is forgotten.
        earlier = "job = ? AND worker = ? AND state"
        tx.execute(f"DELETE FROM leases WHERE {earlier} = 'revoked'", (job, worker))
        tx.execute(f"UPDATE leases SET state = 'revoked' WHERE {earlier} = 'expired'", (job, worker))
        tx.execute(
            "INSERT INTO leases (id, job, worker, network, state, pool, issued_at, expires_at) "
            "VALUES (?, ?, ?, ?, 'active', ?, ?, ?)",
            (lease, job, worker, network, pool, now, now + self.config.lease_seconds),
        )
        tx.execute("UPDATE jobs SET wanted = max(wanted - 1, 0), changed_at = ? WHERE id = ?", (now, job))
        row = self._job(tx, job)
        return LeaseGrant(lease=lease, unit=unit_of(row), policy=policy_of(row))

    @staticmethod
    def _why_no_work(tx: sqlite3.Connection, worker: str, memory: int) -> dict[str, int]:
        row = tx.execute(
            "SELECT count(*) FILTER (WHERE state = 'review') AS review, "
            "count(*) FILTER (WHERE state = 'open' AND memory_bytes > :memory) AS memory, "
            "count(*) FILTER (WHERE state = 'open' AND memory_bytes <= :memory AND voted) AS voted, "
            "count(*) FILTER (WHERE state = 'open' AND memory_bytes <= :memory AND NOT voted) AS others "
            "FROM (SELECT state, memory_bytes, EXISTS (SELECT 1 FROM votes v WHERE v.job = jobs.id AND v.worker = :worker) "
            "AS voted FROM jobs WHERE state IN ('open', 'review'))",
            {"worker": worker, "memory": memory},
        ).fetchone()
        reasons = {
            "you did your part, waiting for others to confirm": row["voted"],
            "being computed by other volunteers": row["others"],
            "being double-checked by the hub": row["review"],
            "needs more memory than you offer": row["memory"],
        }
        return {reason: count for reason, count in reasons.items() if count}

    def _lease(self, tx: sqlite3.Connection, worker: str, lease: str) -> tuple[sqlite3.Row, sqlite3.Row]:
        """The caller's lease and its job."""
        self._worker(tx, worker)
        row = row_or_none(tx.execute("SELECT * FROM leases WHERE id = ? AND worker = ?", (lease, worker)))
        if row is None:
            raise NotFound("no such lease")
        return row, self._job(tx, row["job"])

    @staticmethod
    def _still_undecided(job: sqlite3.Row) -> None:
        if job["state"] not in ("open", "review"):
            raise Gone(f"this task is already {job['state']}")

    @staticmethod
    def _may_deliver(lease: sqlite3.Row) -> None:
        """A result is welcome as long as its task is undecided, also under a lease that was replaced by a newer one."""
        if lease["state"] not in ("active", "expired", "revoked"):
            raise Gone(f"this lease is {lease['state']}")

    def heartbeat(self, worker: str, lease: str) -> None:
        """Keep a lease alive, or raise :class:`Gone` if its result is no longer wanted.

        An expired lease comes back to life: a laptop that slept for an hour may as well finish.
        """
        now = self.now()
        with self.db.write() as tx:
            row, job = self._lease(tx, worker, lease)
            tx.execute("UPDATE workers SET seen_at = ? WHERE id = ?", (now, worker))
            self._still_undecided(job)
            if row["state"] not in ("active", "expired"):
                raise Gone(f"this lease is {row['state']}")
            if now - row["issued_at"] > self.config.max_lease_seconds:
                raise Gone("this lease has reached its maximum duration")
            tx.execute(
                "UPDATE leases SET state = 'active', expires_at = ? WHERE id = ?",
                (now + self.config.lease_seconds, lease),
            )
            if row["state"] == "expired":
                tx.execute("UPDATE workers SET returned = max(returned - 1, 0) WHERE id = ?", (worker,))
                self._evaluate(tx, job["id"])

    def release(self, worker: str, lease: str, request: ReleaseRequest) -> None:
        """Give a task back unfinished."""
        with self.db.write() as tx:
            row, job = self._lease(tx, worker, lease)
            if row["state"] not in ("active", "expired"):
                return
            state = {
                "shutdown": "forgotten",  # the same volunteer may take the task again, any number of times
                "cancelled": "forgotten",
                "declined": "declined",
                "timeout": "declined",
            }.get(request.reason, "error")
            if state == "forgotten":
                tx.execute("DELETE FROM leases WHERE id = ?", (lease,))
            else:
                detail = clean(f"{request.reason}: {request.detail}")
                tx.execute("UPDATE leases SET state = ?, detail = ? WHERE id = ?", (state, detail, lease))
            # How deep a kernel may recurse is much the same everywhere, so that is hardly the computer's fault. But anybody can
            # say so without having tried, and three who do keep the referee busy. Newcomers can only do it now and then.
            volunteer = self._worker(tx, worker)
            blameless = request.reason == "stack_overflow" and self._is_established(volunteer)
            if state != "error" or blameless:
                self._count_returned(tx, worker)
            else:
                # A computer that fails instantly would otherwise always be first in line for the next task.
                self._pause(tx, worker, volunteer["errors"] + 1)
                tx.execute("UPDATE workers SET errors = errors + 1 WHERE id = ?", (worker,))
            if state == "error":
                failed_on = tx.execute(
                    "SELECT count(DISTINCT worker) FROM leases WHERE job = ? AND state = 'error'", (job["id"],)
                ).fetchone()[0]
                if failed_on >= ERROR_WORKERS and job["state"] == "open":
                    # Either the task is impossible or somebody is sabotaging it. This machine finds out which.
                    self._send_to_review(tx, job["id"], "dispute")
                    return
            self._evaluate(tx, job["id"])

    def _pause(self, tx: sqlite3.Connection, worker: str, times: int) -> None:
        pause = min(30.0 * 2 ** min(times, 10), MAX_PAUSE_SECONDS)
        tx.execute("UPDATE workers SET paused_until = max(paused_until, ?) WHERE id = ?", (self.now() + pause, worker))

    def _count_returned(self, tx: sqlite3.Connection, worker: str) -> None:
        """Every result handed in makes up for one task that was not.

        Whoever keeps returning tasks can wait until the one they want is dealt to them. That must take longer than the
        computation. Nobody gets there by switching off a computer: twice everything a volunteer may hold is fine.
        """
        tx.execute("UPDATE workers SET returned = returned + 1 WHERE id = ?", (worker,))
        returned = tx.execute("SELECT returned FROM workers WHERE id = ?", (worker,)).fetchone()["returned"]
        excess = returned - 2 * self.config.max_leases_per_worker
        if excess > 0:
            self._pause(tx, worker, excess)

    # --- results ---------------------------------------------------------------------------------------

    def upload_allowance(self, worker: str, lease: str, digest: str) -> int:
        """How many bytes this lease may still upload."""
        self.check_disk()
        with self.db.read() as tx:
            row, job = self._lease(tx, worker, lease)
            self._still_undecided(job)
            self._may_deliver(row)
            used, files = tx.execute(
                "SELECT coalesce(sum(size), 0), count(*) FROM uploads WHERE lease = ? AND digest != ?", (lease, digest)
            ).fetchone()
            if files >= MAX_OUTPUT_FILES + 2:
                raise HubError("too many files uploaded for one task")
            return int(max(unit_of(job).limits.output_bytes - used, 0))

    def uploaded(self, worker: str, lease: str, digest: str, size: int) -> None:
        with self.db.write() as tx:
            tx.execute(
                "INSERT OR REPLACE INTO uploads (lease, digest, size, worker) VALUES (?, ?, ?, ?)",
                (lease, digest, size, worker),
            )

    def vote(self, worker: str, lease: str, request: VoteRequest) -> None:
        """Record a volunteer's signed result."""
        attestation, outcome, now = request.vote.attestation, request.outcome, self.now()
        with self.db.write() as tx:
            row, job = self._lease(tx, worker, lease)
            earlier = row_or_none(
                tx.execute("SELECT outcome_key FROM votes WHERE job = ? AND worker = ?", (job["id"], worker))
            )
            if earlier is not None:
                if earlier["outcome_key"] != outcome.digest:
                    raise Conflict("you already returned a different result for this task")
                return  # a retry after a lost response
            # Once a result is public, repeating it proves nothing and must earn nothing.
            self._still_undecided(job)
            self._may_deliver(row)
            self._check_vote(tx, worker, lease, job, request)
            tx.execute(
                "INSERT INTO votes (job, worker, network, lease, outcome_key, outcome, vote, verdict, lapsed, pool, "
                "received_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                (
                    job["id"],
                    worker,
                    row["network"],
                    lease,
                    attestation.outcome,
                    outcome.to_canonical().decode("utf-8"),
                    request.vote.to_canonical().decode("utf-8"),
                    row["lapsed"] or row["state"] != "active",
                    row["pool"],
                    now,
                ),
            )
            tx.execute("UPDATE leases SET state = 'voted' WHERE id = ?", (lease,))
            tx.execute("UPDATE workers SET returned = max(returned - 1, 0) WHERE id = ?", (worker,))
            tx.execute(
                "UPDATE leases SET state = 'revoked' WHERE job = ? AND worker = ? AND state IN ('active', 'expired')",
                (job["id"], worker),
            )
            tx.execute("UPDATE workers SET seen_at = ?, errors = 0 WHERE id = ?", (now, worker))
            self._evaluate(tx, job["id"])

    def _check_vote(
        self, tx: sqlite3.Connection, worker: str, lease: str, job: sqlite3.Row, request: VoteRequest
    ) -> None:
        attestation, outcome, unit, policy = request.vote.attestation, request.outcome, unit_of(job), policy_of(job)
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
        if len(outcome.outputs) > MAX_OUTPUT_FILES + 2:
            raise HubError("the outcome lists too many outputs")
        if isinstance(policy, CertificatePolicy):
            if outcome.certified(policy.outputs) != outcome:
                raise HubError("a certificate result must contain exactly the certified outputs")
        elif not {"stdout", "stderr"} <= outcome.outputs.keys():
            raise HubError("the outcome must list stdout and stderr")
        total = 0
        for name, digest in outcome.outputs.items():
            if digest == _EMPTY_BLOB:
                continue
            row = row_or_none(
                tx.execute(
                    "SELECT size FROM uploads WHERE lease = ? AND digest = ? "
                    "UNION SELECT size FROM public_blobs WHERE digest = ? LIMIT 1",
                    (lease, digest, digest),
                )
            )
            if row is None:
                raise HubError(f"output {name} was not uploaded")
            total += row["size"]  # per name, so one file cannot be listed a thousand times for free
        if total > unit.limits.output_bytes:
            raise HubError("the outputs are larger than the task allows")

    # --- the operator ----------------------------------------------------------------------------------

    def suspend(self, worker: str, reason: str) -> None:
        with self.db.write() as tx:
            self._known_worker(tx, worker)
            self._suspend(tx, worker, reason, proven=False)

    def reinstate(self, worker: str) -> None:
        """Give a volunteer a fresh start. Trust has to be earned again."""
        with self.db.write() as tx:
            self._known_worker(tx, worker)
            tx.execute(
                "UPDATE workers SET status = 'active', status_reason = NULL, suspended_at = NULL, proven_wrong = 0, "
                "rejected = 0, streak = 0, errors = 0, returned = 0, paused_until = 0 WHERE id = ?",
                (worker,),
            )

    def approve(self, worker: str, approved: bool = True) -> None:
        with self.db.write() as tx:
            self._known_worker(tx, worker)
            tx.execute("UPDATE workers SET approved = ? WHERE id = ?", (approved, worker))

    @staticmethod
    def _known_worker(tx: sqlite3.Connection, worker: str) -> None:
        if row_or_none(tx.execute("SELECT id FROM workers WHERE id = ?", (worker,))) is None:
            raise NotFound(f"no volunteer {worker}")

    # --- housekeeping ----------------------------------------------------------------------------------

    def tick(self) -> None:
        """Expire leases, hand starving jobs to the referee, release waiting tasks, forget old nonces. Call every few seconds."""
        now, since = self.now(), self.now() - self._ticked_at
        self._ticked_at = now
        with self.db.write() as tx:
            tx.execute("DELETE FROM nonces WHERE expires_at < ?", (int(now),))
            if not 0 <= since <= CLOCK_JUMP_SECONDS:
                self._forgive_absence(tx)  # this machine slept, or its clock was set
            expired = tx.execute(
                "SELECT id, job, worker FROM leases WHERE state = 'active' AND (expires_at < ? OR issued_at < ?)",
                (now, now - self.config.max_lease_seconds),
            ).fetchall()
            tx.executemany(
                "UPDATE leases SET state = 'expired', lapsed = 1 WHERE id = ?", [(row["id"],) for row in expired]
            )
            for row in expired:
                self._count_returned(tx, row["worker"])
            for job in sorted({row["job"] for row in expired}):
                self._evaluate(tx, job)
            self._active_volunteers = self._count_active(tx)
        self._help_the_starving()
        self.resume()

    def _help_the_starving(self) -> None:
        """Let the referee do what no volunteer can.

        To find that, every task that waits for another opinion has to be looked at. That is done now and then, and without
        making anybody wait for it. Only what was found is looked at again while nobody else can write.
        """
        if 0 <= self.now() - self._searched_at < self.config.starvation_seconds / 6:
            return
        self._searched_at = self.now()
        with self.db.read() as tx:
            found = self._starving(tx)
        if found:
            with self.db.write() as tx:
                for job in self._starving(tx, among=found):
                    self._send_to_review(tx, job, "dispute")

    def _starving(self, tx: sqlite3.Connection, among: Sequence[int] = ()) -> list[int]:
        """Jobs somebody already worked on, but that no volunteer who is still around may take.

        While this hub was absent, nobody could be seen. For a while after that, whoever was around before still counts.
        """
        recent = self.now() - RECENTLY_SEEN_SECONDS
        if recent < self._awake_since:
            recent = min(recent, self._last_seen - RECENTLY_SEEN_SECONDS)
        only = f"AND j.id IN ({', '.join(map(str, among))}) " if among else ""
        rows = tx.execute(
            # Most accounts belong to somebody who tried it once. Going through all of them for every task took seconds.
            "WITH around AS MATERIALIZED (SELECT id, memory_bytes FROM workers "
            "  WHERE status = 'active' AND seen_at > :recent AND (approved OR :open)) "
            f"SELECT j.id FROM jobs j WHERE j.state = 'open' AND j.wanted > 0 AND j.changed_at < :quiet {only}"
            "AND (EXISTS (SELECT 1 FROM votes v WHERE v.job = j.id) "
            "  OR EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.state IN ('error', 'declined'))) "
            "AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active') "
            "AND NOT EXISTS (SELECT 1 FROM around w WHERE w.memory_bytes >= j.memory_bytes "
            "  AND NOT EXISTS (SELECT 1 FROM votes v WHERE v.job = j.id AND v.worker = w.id) "
            "  AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.worker = w.id AND l.state = 'declined') "
            "  AND (SELECT count(*) FROM leases l WHERE l.job = j.id AND l.worker = w.id AND l.state = 'error') "
            "      < :errors) "
            "ORDER BY j.changed_at LIMIT 100",
            {
                "quiet": self.now() - self.config.starvation_seconds,
                "recent": recent,
                "open": self.config.registration == "open",
                "errors": MAX_ERRORS_PER_WORKER,
            },
        )
        return [row["id"] for row in rows]

    def collect_garbage(self, stop: threading.Event | None = None) -> int:
        """Delete blobs nobody refers to: outputs of rejected votes, abandoned uploads. Returns how many.

        May take long. Ends early when ``stop`` is set.
        """
        deleted, cutoff = 0, self.now() - UNREFERENCED_BLOB_SECONDS
        self._forget_old_leases()
        for table, column in (
            ("uploads", "lease"),
            ("supplies", "submitter"),
        ):  # no longer matters once a file is public
            found = f"SELECT digest, {column} FROM {table} WHERE digest IN (SELECT digest FROM public_blobs)"
            self._delete_in_portions(found, {}, f"DELETE FROM {table} WHERE digest = ? AND {column} = ?")
        for digest in list(self.blobs):
            if stop is not None and stop.is_set():
                break
            try:
                recent = self.blobs.path(digest).stat().st_mtime > cutoff
            except FileNotFoundError:
                continue
            if recent:
                continue
            with self.db.read() as tx:
                if self._is_needed(tx, digest):
                    continue
            with self.db.write() as tx:  # exclusive, so nothing can start referring to the blob meanwhile
                if not self._is_needed(tx, digest):
                    self.blobs.delete(digest)
                    tx.execute("DELETE FROM uploads WHERE digest = ?", (digest,))
                    tx.execute("DELETE FROM supplies WHERE digest = ?", (digest,))
                    deleted += 1
        return deleted

    @staticmethod
    def _is_needed(tx: sqlite3.Connection, digest: str) -> bool:
        query = (
            "SELECT EXISTS (SELECT 1 FROM public_blobs WHERE digest = :digest) OR EXISTS "
            "(SELECT 1 FROM uploads u JOIN leases l ON l.id = u.lease JOIN jobs j ON j.id = l.job "
            " WHERE u.digest = :digest AND j.state IN ('open', 'review') AND l.state IN ('active', 'expired', 'voted'))"
        )
        return bool(tx.execute(query, {"digest": digest}).fetchone()[0])

    def _forget_old_leases(self) -> None:
        """Votes are kept for good. Leases have no purpose once their task is settled, or when nobody can use them any more.

        For a while, a late or repeated request still gets a proper answer. What was handed in under a lease is forgotten with
        it. Otherwise it would look as if it never had been, and too much of that keeps a volunteer from sending more.
        """
        over = (
            "SELECT l.id FROM leases l JOIN jobs j ON j.id = l.job WHERE l.state != 'active' AND "
            "((j.state IN ('accepted', 'failed', 'cancelled') AND l.expires_at < :late) "
            " OR (l.state IN ('expired', 'revoked') AND l.issued_at < :too_old))"
        )
        now = self.now()
        self._delete_in_portions(
            over,
            {"late": now - OLD_LEASE_SECONDS, "too_old": now - self.config.max_lease_seconds},
            "DELETE FROM uploads WHERE lease = (SELECT id FROM leases WHERE id = ? AND state = 'voted')",
            "DELETE FROM leases WHERE id = ? AND state != 'active'",
        )

    def _delete_in_portions(self, found: str, bind: Mapping[str, object], *deletions: str) -> None:
        """Apply ``deletions`` to every row that the query ``found`` finds.

        Finding them and deleting all of them may take a while. That must not hold up anybody.
        """
        with self.db.read() as tx:
            rows = [tuple(row) for row in tx.execute(found, bind)]
        for start in range(0, len(rows), 1000):
            with self.db.write() as tx:
                for deletion in deletions:
                    tx.executemany(deletion, rows[start : start + 1000])


__all__ = [
    "RECENTLY_SEEN_SECONDS",
    "Claim",
    "Conflict",
    "Forbidden",
    "Gone",
    "Hub",
    "HubError",
    "Missing",
    "NotFound",
    "OutOfSpace",
    "Review",
    "TooMany",
]
