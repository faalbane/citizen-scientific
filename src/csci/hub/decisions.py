"""When a result is believed, and what happens when it should not have been.

The rules, all of which follow from one fact: running a unit is deterministic.

1. If two volunteers return different outcomes, at least one of them is wrong. There is nothing to count. The *referee*,
   which is this machine running the unit itself, finds out who.
2. Agreement is only worth something between volunteers who are independent and have something to lose: different networks,
   and a history of accepted results. Anything less is checked by the referee, at once if it is idle.
3. Even good agreement is audited at random, after the votes are in, so that nobody can know when a lie is safe.
4. Volunteers cannot make a task fail. They can only make the referee look at it.
5. Being proven wrong has consequences, for the volunteer and for every result that rested on them. Being unlucky does not.
"""

from __future__ import annotations

import logging
import sqlite3
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal

from csci.evidence import MAX_VOTES, AcceptEntry, AuditEntry, Claims, RetractEntry, Vote
from csci.hub.db import row_or_none
from csci.hub.graphs import Graphs
from csci.hub.state import MEGA, PATIENCE, RECENTLY_SEEN_SECONDS, clean, outcome_of, policy_of, unit_of
from csci.identity import short_id
from csci.model import CertificatePolicy, Outcome, QuorumPolicy, Unit

MAX_REFUTED: Final = 2  # certificate claims the checker rejects before the referee runs the kernel itself
MAX_REFEREE_ERRORS: Final = 3
MIN_STRIKES: Final = 3
EXPOSED_POOL: Final = 4
AUDIT_QUEUE_LIMIT: Final = 1000
AUDIT_RETRY_SECONDS: Final = 3600
STALLED_SEARCH_SECONDS: Final = 10.0
OWED: Final = 1.0  # audit priorities from here on are obligations and are never dropped
DOUBTFUL: Final = 2.0

log = logging.getLogger("csci.hub")

ReviewKind = Literal["check", "audit", "dispute", "background"]
Lane = Literal["check", "execute"]

# In a query for workers: whether this one has ever done anything for this hub.
_HAS_A_RECORD: Final = "(approved OR accepted >= max(:probation, 1))"

_VOTES: Final = (
    "SELECT v.*, w.approved, w.streak FROM votes v JOIN workers w ON w.id = v.worker "
    "WHERE v.job = ? AND v.verdict IN ('pending', 'refuted') ORDER BY v.id"
)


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
    claims: tuple[Claim, ...] = ()


class Decisions(Graphs):
    """The part of the state machine that decides."""

    _found_nothing_stalled_at = 0.0

    # --- weighing votes --------------------------------------------------------------------------------

    def _evaluate(self, tx: sqlite3.Connection, job_id: int) -> None:
        """Work out what an open job needs next. Depends only on current votes and leases, so repeating it is harmless."""
        job = self._job(tx, job_id)
        if job["state"] != "open":
            return
        votes = tx.execute(_VOTES, (job_id,)).fetchall()
        pending = [vote for vote in votes if vote["verdict"] == "pending"]
        policy = policy_of(job)
        if len({vote["outcome_key"] for vote in pending}) > 1 or len(votes) - len(pending) >= MAX_REFUTED:
            self._send_to_review(tx, job_id, "dispute")
            return
        if isinstance(policy, CertificatePolicy):
            quorum = 1
            if any(not vote["checked"] and outcome_of(vote).status == "ok" for vote in pending):
                self._send_to_review(tx, job_id, "check")
                return
        else:
            quorum = policy.quorum

        needed, audit_welcome = quorum - len(pending), False
        if needed <= 0:
            step = self._confidence(tx, job, pending, quorum)
            if step in ("accept", "accept, audit later"):
                method: Literal["quorum", "certificate"] = "quorum" if job["mode"] == "quorum" else "certificate"
                self._accept(tx, job, outcome_of(pending[0]), method=method, audited=False, owed=step != "accept")
                return
            if step == "audit first":
                self._send_to_review(tx, job_id, "audit")
                return
            needed, audit_welcome = 1, job["referee_errors"] < MAX_REFEREE_ERRORS
        active = tx.execute("SELECT count(*) FROM leases WHERE job = ? AND state = 'active'", (job_id,)).fetchone()[0]
        tx.execute(
            "UPDATE jobs SET wanted = ?, review = ?, changed_at = ? WHERE id = ?",
            (max(needed - active, 0), "audit" if audit_welcome else None, self.now(), job_id),
        )

    def _confidence(
        self, tx: sqlite3.Connection, job: sqlite3.Row, supporters: list[sqlite3.Row], quorum: int
    ) -> Literal["accept", "accept, audit later", "audit first", "one more vote"]:
        """How far to trust volunteers who all returned the same outcome."""
        referee_can = job["referee_errors"] < MAX_REFEREE_ERRORS
        effortless = outcome_of(supporters[0]).status == "failed" or self._already_public(
            tx, job["core_key"], job["id"]
        )
        if effortless and referee_can:
            return "audit first"  # anybody can claim a crash or repeat a published answer without computing anything
        risky = self._audit_priority(supporters) >= OWED
        if self._independent(supporters) >= quorum and (not risky or not referee_can):
            return "accept"
        waiting = tx.execute("SELECT count(*) FROM jobs WHERE state = 'review' AND review = 'audit'").fetchone()[0]
        if referee_can and waiting < self.config.referee_cores:
            return "audit first"
        # The referee is busy. Do not make a whole crowd of newcomers wait for one machine: take one vote more than usual
        # now and check afterwards. Unless they all sit in one place, where one more vote adds nothing.
        if len(supporters) <= quorum:
            return "one more vote"
        in_one_place = len({vote["network"] for vote in supporters}) == 1
        return "audit first" if in_one_place and referee_can else "accept, audit later"

    def _is_established(self, worker: sqlite3.Row) -> bool:
        return bool(worker["approved"]) or worker["streak"] >= self.config.probation

    def _independent(self, votes: list[sqlite3.Row]) -> int:
        """Votes that count in full.

        Those of volunteers whom the operator approved, whatever the circumstances. Of the others, established volunteers,
        one per network, whose lease never expired: whoever lets go of a task and comes back chooses the moment.
        """
        approved = sum(1 for vote in votes if vote["approved"])
        others = {
            vote["network"]
            for vote in votes
            if not vote["approved"] and not vote["lapsed"] and self._is_established(vote)
        }
        return approved + len(others)

    def _audit_priority(self, supporters: list[sqlite3.Row]) -> float:
        """Probability of re-executing an accepted result; 1 and above means always.

        High for volunteers with little history. High for tasks drawn from a small pool, where two colluding volunteers
        are likely to be dealt the same one. Otherwise ``audit_rate``.
        """
        if self.config.audit_rate == 0:
            return 0.0
        if any(vote["approved"] for vote in supporters):
            return self.config.audit_rate
        newcomer = self.config.probation / max(1, *(vote["streak"] for vote in supporters))
        exposure = EXPOSED_POOL / max(1, min(vote["pool"] for vote in supporters))
        # What is higher than that means that somebody was caught, and is shown to everybody as a doubtful result.
        return min(max(self.config.audit_rate, newcomer, exposure), OWED)

    def _send_to_review(self, tx: sqlite3.Connection, job: int, reason: str) -> None:
        tx.execute(
            "UPDATE jobs SET state = 'review', review = ?, wanted = 0, changed_at = ? WHERE id = ?",
            (reason, self.now(), job),
        )

    def _reopen(self, tx: sqlite3.Connection, job: int) -> None:
        tx.execute("UPDATE jobs SET state = 'open', review = NULL WHERE id = ?", (job,))
        self._evaluate(tx, job)

    # --- settling --------------------------------------------------------------------------------------

    def _accept(
        self,
        tx: sqlite3.Connection,
        job: sqlite3.Row,
        outcome: Outcome,
        *,
        method: Literal["quorum", "certificate", "audit"],
        audited: bool,
        owed: bool = False,
    ) -> None:
        """Make ``outcome`` the job's result, write the receipt, settle every vote and move the runs along."""
        key, now = outcome.digest, self.now()
        votes = tx.execute(_VOTES, (job["id"],)).fetchall()
        # Whoever returned this was right, even if a checker that samples has refused it once.
        supporters = [vote for vote in votes if vote["outcome_key"] == key]
        dissenters = [vote for vote in votes if vote not in supporters]
        for verdict, group in (("accepted", supporters), ("rejected", dissenters)):
            tx.executemany("UPDATE votes SET verdict = ? WHERE id = ?", [(verdict, vote["id"]) for vote in group])
        index = self._append_receipt(tx, job, outcome, supporters, dissenters, method=method, audited=audited)
        tx.execute(
            "UPDATE jobs SET state = 'accepted', review = NULL, detail = NULL, wanted = 0, outcome = ?, "
            "receipt = ?, audited = ?, changed_at = ? WHERE id = ?",
            (outcome.to_canonical().decode("utf-8"), index, audited, now, job["id"]),
        )
        tx.execute("UPDATE leases SET state = 'revoked' WHERE job = ? AND state IN ('active', 'expired')", (job["id"],))
        for vote in supporters:
            self._credit(tx, vote, outcome.fuel)
        for vote in dissenters:
            self._strike(tx, vote["worker"])
        if not audited:
            priority = self._audit_priority(supporters)
            self._queue_audit(tx, job["id"], max(priority, OWED) if owed else priority)
        self._job_settled(tx, job["id"])

    def _append_receipt(
        self,
        tx: sqlite3.Connection,
        job: sqlite3.Row,
        outcome: Outcome,
        supporters: list[sqlite3.Row],
        dissenters: list[sqlite3.Row],
        *,
        method: Literal["quorum", "certificate", "audit"],
        audited: bool,
    ) -> int:
        for digest in outcome.outputs.values():
            self._publish_blob(tx, digest)
        return self.log.append(
            tx,
            AcceptEntry(
                unit=unit_of(job),
                policy=policy_of(job),
                outcome=outcome,
                # Volunteers decide how many votes there are, and must not be able to make a receipt that cannot be written.
                votes=[Vote.from_json(vote["vote"]) for vote in supporters[:MAX_VOTES]],
                dissent=[Vote.from_json(vote["vote"]) for vote in dissenters[:MAX_VOTES]],
                claims=Claims(method=method, audited=audited, accepted_at=int(self.now())),
            ),
        )

    def _fail(self, tx: sqlite3.Connection, job: int, detail: str) -> None:
        """Give up on a job. Its votes are void: nobody knows who was right."""
        tx.execute(
            "UPDATE jobs SET state = 'failed', review = NULL, wanted = 0, detail = ?, changed_at = ? WHERE id = ?",
            (clean(detail), self.now(), job),
        )
        tx.execute("UPDATE votes SET verdict = 'void' WHERE job = ? AND verdict IN ('pending', 'refuted')", (job,))
        tx.execute("UPDATE leases SET state = 'revoked' WHERE job = ? AND state IN ('active', 'expired')", (job,))
        self._job_settled(tx, job)

    def _queue_audit(self, tx: sqlite3.Connection, job: int, priority: float) -> None:
        if priority < OWED:
            if self._random.random() >= priority:
                return
            optional = tx.execute("SELECT count(*) FROM audits WHERE priority < ?", (OWED,)).fetchone()[0]
            if optional >= AUDIT_QUEUE_LIMIT:
                # Another one has to go. If it were always the new one, everybody could see when lying is safe.
                tx.execute(
                    "DELETE FROM audits WHERE job = (SELECT job FROM audits WHERE priority < ? LIMIT 1 OFFSET ?)",
                    (OWED, self._random.randrange(optional)),
                )
        tx.execute(
            "INSERT INTO audits (job, priority, not_before) VALUES (?, ?, ?) "
            "ON CONFLICT (job) DO UPDATE SET priority = max(priority, excluded.priority)",
            (job, priority, self.now()),
        )

    # --- consequences ----------------------------------------------------------------------------------

    @staticmethod
    def _credit(tx: sqlite3.Connection, vote: sqlite3.Row, fuel: int) -> None:
        # An answer given long after everybody else could have been waited for, so it earns credit but no trust.
        tx.execute(
            "UPDATE workers SET accepted = accepted + 1, streak = streak + ?, errors = 0, megafuel = megafuel + ? "
            "WHERE id = ?",
            (0 if vote["lapsed"] else 1, fuel // MEGA, vote["worker"]),
        )

    def _strike(self, tx: sqlite3.Connection, worker: str) -> None:
        """One wrong result. Could be a cosmic ray, so it costs trust first and membership only when it keeps happening."""
        tx.execute(
            "UPDATE workers SET overruled_at = ?, rejected = rejected + 1, streak = 0 WHERE id = ?",
            (self.now(), worker),
        )
        row = tx.execute("SELECT accepted, rejected FROM workers WHERE id = ?", (worker,)).fetchone()
        if row["rejected"] >= max(MIN_STRIKES, row["accepted"] / 100):
            reason = (
                f"{row['rejected']} results were wrong. This can be faulty memory or an overclocked processor: run "
                "`csci doctor`, then ask the operator to reinstate you"
            )
            self._suspend(tx, worker, reason, proven=False)

    def _suspend(self, tx: sqlite3.Connection, worker: str, reason: str, *, proven: bool) -> None:
        changed = tx.execute(
            "UPDATE workers SET status = 'suspended', status_reason = ?, suspended_at = ?, proven_wrong = ? "
            "WHERE id = ? AND status = 'active'",
            (reason, self.now(), proven, worker),
        ).rowcount
        if not changed:
            return
        platform = tx.execute("SELECT platform FROM workers WHERE id = ?", (worker,)).fetchone()["platform"]
        log.warning("suspended volunteer %s, who works on %s: %s", short_id(worker), platform, reason)
        affected = {
            row["job"]
            for row in tx.execute(
                "SELECT job FROM votes WHERE worker = :worker AND verdict IN ('pending', 'refuted') "
                "UNION SELECT job FROM leases WHERE worker = :worker AND state = 'active'",
                {"worker": worker},
            )
        }
        tx.execute("UPDATE leases SET state = 'revoked' WHERE worker = ? AND state = 'active'", (worker,))
        tx.execute(
            "UPDATE votes SET verdict = 'void' WHERE worker = ? AND verdict IN ('pending', 'refuted')", (worker,)
        )
        if proven:
            self._doubt(tx, worker)
        for job in sorted(affected):
            row = self._job(tx, job)
            if row["state"] == "review" and row["review"] == "check":
                self._reopen(tx, job)  # the claim that was to be checked may be gone
            else:
                self._evaluate(tx, job)

    @staticmethod
    def _doubt_query() -> str:
        return (
            "SELECT v.job, (SELECT count(*) FROM votes o JOIN workers w ON w.id = o.worker WHERE o.job = v.job "
            "  AND o.verdict = 'accepted' AND o.worker != :worker AND NOT w.proven_wrong) AS support, "
            "CASE j.mode WHEN 'quorum' THEN json_extract(j.policy, '$.quorum') ELSE 1 END AS quorum "
            "FROM votes v JOIN jobs j ON j.id = v.job "
            "WHERE v.worker = :worker AND v.verdict = 'accepted' AND j.state = 'accepted' AND NOT j.audited"
        )

    def _doubt(self, tx: sqlite3.Connection, worker: str) -> None:
        """Re-audit every accepted result that no longer has a quorum without this volunteer.

        Each lie confirmed that way exposes the partners who signed it, whose results are then doubted in turn.
        """
        for row in tx.execute(self._doubt_query(), {"worker": worker}).fetchall():
            if row["support"] < row["quorum"]:
                self._queue_audit(tx, row["job"], DOUBTFUL + (row["support"] == 0))

    # --- the referee -----------------------------------------------------------------------------------

    def next_review(self, lane: Lane, busy: Iterable[int] = (), *, background_first: bool = False) -> Review | None:
        """The next thing for this machine to execute, skipping jobs it is already working on.

        Checkers have a lane of their own, because they take seconds and must not queue behind re-executions that take
        hours. ``background_first`` lets the caller guarantee that owed audits make progress under constant load.
        """
        skip = set(busy)
        if lane == "check":
            return self._waiting_review(("check",), skip)
        self._volunteer_for_audit()
        review = self._owed_audit(skip) if background_first else None
        review = review or self._waiting_review(("audit", "dispute"), skip) or self._owed_audit(skip)
        if review is None and self.config.idle_audits:
            review = self._idle_audit(skip)
        return review

    def _waiting_review(self, kinds: tuple[ReviewKind, ...], skip: set[int]) -> Review | None:
        marks = ", ".join("?" * len(kinds))
        with self.db.read() as tx:
            query = f"SELECT * FROM jobs WHERE state = 'review' AND review IN ({marks}) ORDER BY changed_at, id"
            for job in tx.execute(query, kinds):
                if job["id"] in skip:
                    continue
                votes = tx.execute(
                    "SELECT * FROM votes WHERE job = ? AND verdict = 'pending' AND NOT checked ORDER BY id",
                    (job["id"],),
                )
                claims = tuple(Claim(vote["id"], outcome_of(vote)) for vote in votes if job["review"] == "check")
                usable = tuple(claim for claim in claims if claim.outcome.status == "ok")
                return Review(job["id"], job["review"], unit_of(job), policy_of(job), usable)
        return None

    def _owed_audit(self, skip: set[int]) -> Review | None:
        with self.db.read() as tx:
            query = "SELECT job FROM audits WHERE not_before <= ? ORDER BY priority DESC, not_before LIMIT ?"
            for row in tx.execute(query, (self.now(), len(skip) + 1)):
                if row["job"] not in skip:
                    return self._background(tx, row["job"])
        return None

    def _idle_audit(self, skip: set[int]) -> Review | None:
        """Nothing is waiting, so look at something nobody asked about."""
        with self.db.read() as tx:
            rows = tx.execute(
                "SELECT id FROM jobs j WHERE state = 'accepted' AND NOT audited AND NOT EXISTS "
                "(SELECT 1 FROM audits a WHERE a.job = j.id) ORDER BY random() LIMIT ?",
                (len(skip) + 1,),
            )
            for row in rows:
                if row["id"] not in skip:
                    return self._background(tx, row["id"])
        return None

    def _background(self, tx: sqlite3.Connection, job_id: int) -> Review:
        job = self._job(tx, job_id)
        return Review(job_id, "background", unit_of(job), policy_of(job))

    def blocking_reviews(self) -> int:
        """Jobs that cannot continue before this machine has executed something."""
        with self.db.read() as tx:
            query = "SELECT count(*) FROM jobs WHERE state = 'review' AND review IN ('audit', 'dispute')"
            return int(tx.execute(query).fetchone()[0])

    def _volunteer_for_audit(self) -> None:
        """If nothing is waiting for the referee, take on a job that has its votes but still wants another opinion."""
        with self.db.write() as tx:
            waiting = "SELECT 1 FROM jobs WHERE state = 'review' AND review IN ('audit', 'dispute') LIMIT 1"
            if row_or_none(tx.execute(waiting)) is not None:
                return
            row = row_or_none(
                tx.execute(
                    "SELECT id FROM jobs j WHERE state = 'open' AND review = 'audit' AND NOT EXISTS "
                    "(SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active') ORDER BY height DESC, id LIMIT 1"
                )
            )
            if row is not None:
                self._send_to_review(tx, row["id"], "audit")
                return
        self._volunteer_for_a_stalled_task()

    def _volunteer_for_a_stalled_task(self) -> None:
        """Give the missing opinion on something that has waited for too long.

        Somebody has done their part and has nothing else to do. Others could do theirs, but they do not, because they are
        slow, or want to hold everything up. Each of them could otherwise bring a small hub to a standstill.
        """
        if 0 <= self.now() - self._found_nothing_stalled_at < STALLED_SEARCH_SECONDS:
            return
        with self.db.read() as tx:  # there may be many votes to go through, and nobody has to wait for that
            job = self._stalled(tx)
        if job is None:
            self._found_nothing_stalled_at = self.now()
            return
        with self.db.write() as tx:
            if self._stalled(tx, job) is not None:
                self._send_to_review(tx, job, "dispute")

    def _stalled(self, tx: sqlite3.Connection, only: int | None = None) -> int | None:
        """One of those tasks. What somebody has begun lately is spared, but not for ever: they could begin again and again."""
        patience = PATIENCE.format(unit="j.unit")
        long_ago, much_longer_ago = f"(:now - {patience})", f"(:now - 3 * {patience})"
        begun = "SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active'"
        which = f"AND v.job = {only} " if only is not None else ""
        row = row_or_none(
            tx.execute(
                "WITH idle AS MATERIALIZED (SELECT w.id FROM workers w WHERE w.status = 'active' AND w.seen_at > :recent "
                "  AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.worker = w.id AND l.state = 'active')) "
                f"SELECT j.id FROM idle CROSS JOIN votes v ON v.worker = idle.id AND v.verdict = 'pending' {which}"
                "JOIN jobs j ON j.id = v.job "
                f"WHERE j.state = 'open' AND v.received_at < {long_ago} "
                f"AND (v.received_at < {much_longer_ago} OR NOT EXISTS ({begun} AND l.issued_at > {long_ago})) "
                f"ORDER BY EXISTS ({begun}), j.height DESC, v.id LIMIT 1",
                {"now": self.now(), "recent": self.now() - RECENTLY_SEEN_SECONDS, **self.patience},
            )
        )
        return None if row is None else int(row["id"])

    def claim_checked(self, review: Review, claim: Claim, *, valid: bool) -> None:
        """Record what the checker said about a certificate claim."""
        with self.db.write() as tx:
            job = self._job(tx, review.job)
            vote = row_or_none(tx.execute("SELECT * FROM votes WHERE id = ?", (claim.vote,)))
            if job["state"] != "review" or job["review"] != "check" or vote is None or vote["verdict"] != "pending":
                return  # cancelled, or the volunteer was suspended, while the checker ran
            if valid:
                tx.execute("UPDATE votes SET checked = 1 WHERE id = ?", (claim.vote,))
            else:
                tx.execute("UPDATE votes SET verdict = 'refuted' WHERE id = ?", (claim.vote,))
            self._reopen(tx, review.job)

    def _contradicted(self, tx: sqlite3.Connection, review: Review, outcome: Outcome) -> list[sqlite3.Row]:
        """Volunteers whose results would be declared wrong by recording this outcome."""
        verdict = "accepted" if review.kind == "background" else "pending"
        return tx.execute(
            f"SELECT w.id, {_HAS_A_RECORD} AS has_a_record FROM votes v JOIN workers w ON w.id = v.worker "
            "WHERE v.job = :job AND v.verdict = :verdict AND v.outcome_key != :outcome",
            {
                "job": review.job,
                "verdict": verdict,
                "outcome": outcome.digest,
                "probation": self.config.probation,
            },
        ).fetchall()

    def unit_executed(self, review: Review, outcome: Outcome, *, reproduced: bool) -> bool:
        """Record what this machine got when it ran the unit itself. Its word is final.

        So it has to be sure before it contradicts anybody. If ``outcome`` does, and was not ``reproduced`` yet, nothing is
        recorded and the answer is False. Only this transaction can tell: votes keep coming in while a unit is running.
        """
        with self.db.write() as tx:
            job = self._job(tx, review.job)
            contradicted = self._contradicted(tx, review, outcome)
            differs = review.kind == "background" and outcome_of(job).digest != outcome.digest
            if (contradicted or differs) and not reproduced:
                return False
            if any(volunteer["has_a_record"] for volunteer in contradicted) and self._too_many_overruled(tx):
                self._ask_operator(tx, review)
                return True
            if review.kind == "background":
                self._audit_done(tx, job, outcome)
                return True
            if job["state"] != "review":
                return True
            votes = tx.execute(
                "SELECT outcome_key FROM votes WHERE job = ? AND verdict = 'pending'", (job["id"],)
            ).fetchall()
            support = sum(1 for vote in votes if vote["outcome_key"] == outcome.digest)
            culprits = self._shared_a_wrong_answer(tx, job["id"], outcome.digest, "pending")
            policy = policy_of(job)
            method: Literal["quorum", "certificate", "audit"] = "audit"
            if isinstance(policy, QuorumPolicy) and support >= policy.quorum:
                method = "quorum"
            elif isinstance(policy, CertificatePolicy) and support:
                method = "certificate"
            self._accept(tx, job, outcome, method=method, audited=True)
            self._suspend_culprits(tx, culprits)
        return True

    def undecidable(self, review: Review, detail: str) -> None:
        """The task itself is broken: even an honest execution cannot satisfy its policy."""
        with self.db.write() as tx:
            if self._job(tx, review.job)["state"] == "review":
                self._fail(tx, review.job, detail)

    def review_failed(self, review: Review, reason: str) -> None:
        """This machine could not execute the unit or the checker."""
        with self.db.write() as tx:
            if review.kind == "background":
                self._postpone_audit(tx, review.job)
                return
            job = self._job(tx, review.job)
            if job["state"] != "review":
                return
            errors = job["referee_errors"] + 1
            tx.execute(
                "UPDATE jobs SET referee_errors = ?, changed_at = ? WHERE id = ?", (errors, self.now(), review.job)
            )
            if errors < MAX_REFEREE_ERRORS:
                return  # stays in review and is tried again
            if review.kind == "audit":
                self._reopen(tx, review.job)  # decide without this machine, on the strength of the votes
            elif review.kind == "check":
                # A claim can be made so that its checker crashes. That says nothing about the task, so run the kernel instead.
                tx.execute("UPDATE jobs SET referee_errors = 0 WHERE id = ?", (review.job,))
                self._send_to_review(tx, review.job, "dispute")
            else:
                self._fail(tx, review.job, f"the hub cannot run this task to settle it: {reason}")

    def _postpone_audit(self, tx: sqlite3.Connection, job: int) -> None:
        """Come back to it later. An audit that was only for passing the time has no entry yet, and would be next again."""
        tx.execute(
            "INSERT INTO audits (job, priority, not_before) VALUES (?, 0, ?) "
            "ON CONFLICT (job) DO UPDATE SET not_before = excluded.not_before",
            (job, self.now() + AUDIT_RETRY_SECONDS),
        )

    def _audit_done(self, tx: sqlite3.Connection, job: sqlite3.Row, outcome: Outcome) -> None:
        tx.execute("DELETE FROM audits WHERE job = ?", (job["id"],))
        if job["state"] != "accepted" or job["audited"]:
            return
        if outcome_of(job).digest == outcome.digest:
            self.log.append(tx, AuditEntry(index=job["receipt"], audited_at=int(self.now())))
            tx.execute("UPDATE jobs SET audited = 1 WHERE id = ?", (job["id"],))
        else:
            self._retract(tx, job, outcome)

    @staticmethod
    def _shared_a_wrong_answer(
        tx: sqlite3.Connection, job: int, truth: str, verdict: Literal["pending", "accepted"]
    ) -> list[str]:
        """Volunteers who returned the same wrong outcome as somebody else.

        Hardware faults do not agree with each other. Two identical wrong answers mean collusion, or a bug that breaks
        determinism; either way nobody involved can be relied on until the operator has looked.
        """
        rows = tx.execute(
            "SELECT worker, outcome_key FROM votes WHERE job = ? AND verdict = ? AND outcome_key != ?",
            (job, verdict, truth),
        ).fetchall()
        shared = {key for key, count in Counter(row["outcome_key"] for row in rows).items() if count > 1}
        return [row["worker"] for row in rows if row["outcome_key"] in shared]

    def _suspend_culprits(self, tx: sqlite3.Connection, workers: list[str]) -> None:
        for worker in workers:
            self._suspend(tx, worker, "returned the same wrong result as another volunteer", proven=True)

    def _retract(self, tx: sqlite3.Connection, job: sqlite3.Row, right: Outcome) -> None:
        """An accepted result was wrong. Say so in the log, record the right one, and redo whatever was built on it."""
        now, wrong = self.now(), outcome_of(job)
        self.log.append(
            tx,
            RetractEntry(
                index=job["receipt"],
                outcome=right,
                reason="re-executing the task on the hub gave a different result",
                retracted_at=int(now),
            ),
        )
        culprits = self._shared_a_wrong_answer(tx, job["id"], right.digest, "accepted")
        votes = "SELECT * FROM votes WHERE job = ? AND verdict = ? ORDER BY id"
        misled = tx.execute(votes, (job["id"], "accepted")).fetchall()
        vindicated = [
            vote
            for vote in tx.execute(votes, (job["id"], "rejected")).fetchall()
            if vote["outcome_key"] == right.digest
        ]
        for vote in misled:
            tx.execute("UPDATE votes SET verdict = 'rejected' WHERE id = ?", (vote["id"],))
            tx.execute(
                "UPDATE workers SET accepted = accepted - 1, megafuel = megafuel - ? WHERE id = ?",
                (wrong.fuel // MEGA, vote["worker"]),
            )
            self._strike(tx, vote["worker"])
            self._doubt(tx, vote["worker"])
        for vote in vindicated:
            tx.execute("UPDATE votes SET verdict = 'accepted' WHERE id = ?", (vote["id"],))
            tx.execute("UPDATE workers SET rejected = rejected - 1 WHERE id = ?", (vote["worker"],))
            self._credit(tx, vote, right.fuel)
        index = self._append_receipt(tx, job, right, vindicated, misled, method="audit", audited=True)
        tx.execute(
            "UPDATE jobs SET outcome = ?, receipt = ?, audited = 1, changed_at = ? WHERE id = ?",
            (right.to_canonical().decode("utf-8"), index, now, job["id"]),
        )
        runs = tx.execute(
            "SELECT DISTINCT r.id, r.state FROM nodes n JOIN runs r ON r.id = n.run WHERE n.job = ? "
            "AND n.state IN ('done', 'failed') AND r.state IN ('running', 'succeeded', 'failed', 'retracted')",
            (job["id"],),
        ).fetchall()
        for run in runs:
            if run["state"] == "running":
                self._redo(tx, run["id"], job["id"], right)
            else:
                # People may already rely on it. Leave the record as it is, clearly marked. Submitting the same graph
                # again recomputes only what is affected.
                entry = f"log entry {job['receipt']}{' and others' if run['state'] == 'retracted' else ''}"
                detail = f"{entry} turned out to be wrong and retracted; submit the graph again"
                tx.execute("UPDATE runs SET state = 'retracted', detail = ? WHERE id = ?", (detail, run["id"]))
        self._suspend_culprits(tx, culprits)

    # --- circuit breaker -------------------------------------------------------------------------------

    def _too_many_overruled(self, tx: sqlite3.Connection) -> bool:
        """Whether this machine has overruled suspiciously many volunteers with a record lately.

        If a compiler bug made one family of processors compute differently, every honest volunteer who owns one would
        look like a liar. Better to stop and ask than to throw them all out. Those who never had a result accepted do not
        count, and are not protected: anybody can make up as many of them as it takes to stop a hub. For the same reason,
        everybody on one network counts as one, except those whom the operator approved.
        """
        row = row_or_none(tx.execute("SELECT value FROM meta WHERE key = 'breaker_reset'"))
        since = max(self.now() - 86400, float(row["value"]) if row is not None else 0.0)
        count = tx.execute(
            "SELECT count(DISTINCT CASE WHEN approved THEN id ELSE network END) FROM workers "
            f"WHERE overruled_at > :since AND {_HAS_A_RECORD}",
            {"since": since, "probation": self.config.probation},
        ).fetchone()[0]
        return int(count) >= self.config.max_overruled_per_day

    def _ask_operator(self, tx: sqlite3.Connection, review: Review) -> None:
        if review.kind == "background":
            self._postpone_audit(tx, review.job)
        else:
            tx.execute("UPDATE jobs SET review = 'operator' WHERE id = ? AND state = 'review'", (review.job,))

    def needs_operator(self) -> bool:
        """Whether something waits for :meth:`trust_referee`, or would the next time this machine overrules somebody."""
        with self.db.read() as tx:
            parked = "SELECT 1 FROM jobs WHERE state = 'review' AND review = 'operator' LIMIT 1"
            return row_or_none(tx.execute(parked)) is not None or self._too_many_overruled(tx)

    def trust_referee(self) -> int:
        """The operator has looked and sides with this machine. Returns how many jobs were waiting for that."""
        with self.db.write() as tx:
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('breaker_reset', ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (repr(self.now()),),
            )
            tx.execute("UPDATE audits SET not_before = 0")
            return tx.execute(
                "UPDATE jobs SET review = 'dispute' WHERE state = 'review' AND review = 'operator'"
            ).rowcount
