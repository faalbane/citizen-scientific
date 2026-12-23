"""Computations on the hub: from a submitted manifest to finished runs.

A run's nodes wait for their inputs, become jobs once those are known, and finish when their job is settled. Everything here
is iterative, because graphs may be tens of thousands of tasks deep.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections import deque
from collections.abc import Iterable
from typing import Final

from csci.dag import GraphError, MissingOutput, Plan, plan, resolve, satisfies
from csci.evidence import RunEntry, Submission
from csci.hub.db import row_or_none
from csci.hub.state import Conflict, Forbidden, HubError, HubState, NotFound, outcome_of, unit_of
from csci.model import CertificatePolicy, Manifest, Node, Outcome, QuorumPolicy, Unit, policy_digest
from csci.runtime.abi import RUNTIME_ID
from csci.runtime.sandbox import memory_needed

MAX_NODE_BYTES: Final = 2**21
START_BATCH: Final = 200


class Graphs(HubState):
    """The part of the state machine that knows about graphs."""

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
                    f"{identity} may not submit to this hub; its operator can allow it with `csci hub authorize DIR {identity}`"
                )

    def supplied(self, submitter: str, digest: str) -> None:
        """Remember who sent this file, so that they, and only they, can use it in a graph."""
        with self.db.write() as tx:
            tx.execute("INSERT OR IGNORE INTO supplies (digest, submitter) VALUES (?, ?)", (digest, submitter))

    def submit(self, submitter: str, manifest: Manifest, signature: str) -> str:
        """Register a computation and start handing it out."""
        self.check_submitter(submitter)
        now = self.now()
        submission = Submission(hub=self.id, manifest=manifest.digest)
        entry = RunEntry(
            run="pending", submission=submission, submitter=submitter, signature=signature, submitted_at=int(now)
        )
        if not entry.is_valid():
            raise Forbidden("the submission is not signed for this manifest and this hub")
        self.check_disk()
        graph = self._acceptable(manifest, submitter)
        stored = self.blobs.put(manifest.to_canonical())
        position, nodes = {}, []
        for index, name in enumerate(graph.order):
            node = graph.nodes[name]
            position[name] = index
            nodes.append((index, name, self._described(node), graph.height[name], len(node.dependencies())))
        edges = [(position[parent], position[child]) for parent in graph.order for child in graph.children[parent]]
        with self.db.write() as tx:
            sequence = tx.execute("SELECT coalesce(max(seq), 0) + 1 FROM runs").fetchone()[0]
            run = f"{manifest.name[:40].replace('.', '-')}-{sequence}"  # paths that get signed contain no dots
            for digest in {stored, *manifest.blobs()}:
                self._publish_blob(tx, digest)
            # Logged before any result exists, so nobody can later present only the computations that worked out.
            index = self.log.append(tx, entry.model_copy(update={"run": run}))
            tx.execute(
                "INSERT INTO runs (id, seq, name, title, manifest, submitter, state, log_index, total, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?)",
                (run, sequence, manifest.name, manifest.title, stored, submitter, index, len(nodes), now),
            )
            tx.executemany(
                "INSERT INTO nodes (run, seq, id, spec, height, waiting, state) VALUES (?, ?, ?, ?, ?, ?, 'waiting')",
                ((run, *node) for node in nodes),
            )
            tx.executemany("INSERT INTO edges (run, parent, child) VALUES (?, ?, ?)", ((run, *edge) for edge in edges))
        self._start(run)
        return run

    def resume(self) -> None:
        """Hand out what is ready and was left behind.

        Many tasks can wait for the same one. When that is done, only the first few hundred are handed out at once. And this
        process may have been stopped while it was starting a computation.
        """
        left = (
            "SELECT DISTINCT n.run FROM nodes n JOIN runs r ON r.id = n.run "
            "WHERE n.state = 'waiting' AND n.waiting = 0 AND r.state = 'running' ORDER BY r.seq"
        )
        with self.db.read() as tx:
            runs = [row["run"] for row in tx.execute(left)]
        for run in runs:
            self._start(run)

    def _start(self, run: str) -> None:
        """Hand out every task whose inputs are known.

        A few hundred at a time. For tens of thousands it takes many seconds, and nobody else could write meanwhile.
        """
        ready = "SELECT seq FROM nodes WHERE run = ? AND state = 'waiting' AND waiting = 0 ORDER BY seq LIMIT ?"
        while True:
            with self.db.write() as tx:
                batch = [row["seq"] for row in tx.execute(ready, (run, START_BATCH))]
                if not batch:
                    return
                self._schedule(tx, run, batch)
            time.sleep(0.001)  # a lock is not handed on by itself: whoever let go of it would get it right back

    @staticmethod
    def _described(node: Node) -> str:
        """A task as it is stored, and in much the same form sent to every volunteer who takes it."""
        spec = node.to_canonical()
        if len(spec) > MAX_NODE_BYTES:
            raise HubError(f"task {node.id!r} takes {len(spec)} bytes to describe; put large arguments into files")
        return spec.decode("utf-8")

    def _missing(self, digests: Iterable[str], submitter: str) -> list[str]:
        """Files that ``submitter`` has to upload first. One that is here for another reason is not mentioned."""
        usable = (
            "SELECT EXISTS (SELECT 1 FROM public_blobs WHERE digest = :digest) "
            "OR EXISTS (SELECT 1 FROM supplies WHERE digest = :digest AND submitter = :submitter)"
        )
        with self.db.read() as tx:
            return sorted(
                digest
                for digest in digests
                if digest not in self.blobs
                or not tx.execute(usable, {"digest": digest, "submitter": submitter}).fetchone()[0]
            )

    def _acceptable(self, manifest: Manifest, submitter: str) -> Plan:
        """Everything that can be known to go wrong is refused here and not hours later."""
        try:
            graph = plan(manifest)
        except GraphError as exc:
            raise HubError(str(exc)) from exc
        if manifest.runtime != RUNTIME_ID:
            raise HubError(f"the graph targets runtime {manifest.runtime}, this hub runs {RUNTIME_ID}")
        if missing := self._missing(manifest.blobs(), submitter):
            raise Conflict(f"{len(missing)} files have not been uploaded yet, starting with {missing[0]}")
        for info in manifest.kernels.values():
            if self.blobs.size(info.digest) > self.config.max_kernel_bytes:
                raise HubError(f"kernel {info.digest} is larger than this hub's {self.config.max_kernel_bytes} bytes")
        for node in manifest.nodes:
            programs = [(node.kernel, node.limits)]
            if isinstance(node.policy, CertificatePolicy):
                programs.append((node.policy.checker.kernel, node.policy.checker.limits))
            for kernel, limit in programs:
                if limit.memory_bytes > self.max_memory_bytes:
                    raise HubError(
                        f"task {node.id!r} may use {limit.memory_bytes} bytes of memory; this hub can only check "
                        f"tasks of up to {self.max_memory_bytes}"
                    )
                needed = memory_needed(limit, self.blobs.size(kernel))  # with what compiling and the outputs take
                if needed > self.memory_for_referee:
                    raise HubError(
                        f"checking task {node.id!r} can take {needed} bytes of memory, and this hub's computer has "
                        f"{self.memory_for_referee} for that. Lower the limits for memory or output"
                    )
                if limit.fuel > self.config.max_fuel:
                    raise HubError(
                        f"task {node.id!r} may use {limit.fuel} fuel; this hub accepts up to {self.config.max_fuel}. "
                        "Split the work into smaller tasks"
                    )
        return graph

    def _schedule(self, tx: sqlite3.Connection, run: str, ready: Iterable[int]) -> None:
        """Turn nodes whose inputs are known into jobs. Results that are already known complete at once.

        Such a chain of known results can be long, and so can the list of those that waited for one task. After a few
        hundred, the rest stays ready for :meth:`_start` or :meth:`resume`.
        """
        queue = deque(ready)
        for _ in range(START_BATCH):
            if not queue:
                break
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
            job, outcome = self._find_or_create_job(tx, run, unit, node.policy, row["height"])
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
        return {row["id"]: outcome_of(row) for row in rows}

    def _find_or_create_job(
        self, tx: sqlite3.Connection, run: str, unit: Unit, policy: QuorumPolicy | CertificatePolicy, height: int
    ) -> tuple[int, Outcome | None]:
        """The job for this work, and its outcome if it is already known."""
        unit_key, core_key, policy_key, now = unit.key, unit.core_key, policy_digest(policy), self.now()
        row = row_or_none(
            tx.execute("SELECT * FROM jobs WHERE unit_key = ? AND policy_key = ?", (unit_key, policy_key))
        )
        if row is not None:
            job = int(row["id"])
            if row["state"] == "accepted":
                return job, outcome_of(row)
            tx.execute("UPDATE jobs SET run = ?, height = max(height, ?) WHERE id = ?", (run, height, job))
            if row["state"] in ("failed", "cancelled"):
                # Votes of a cancelled job are still good. Those of a job that could not be decided would only lead to the
                # same dead end again.
                self._forget_votes(tx, job, only_incomplete=row["state"] == "cancelled")
                tx.execute("UPDATE jobs SET referee_errors = 0, detail = NULL WHERE id = ?", (job,))
                if self._already_public(tx, core_key, job):
                    self._send_to_review(tx, job, "dispute")
                else:
                    self._reopen(tx, job)
                row = self._job(tx, job)
                if row["state"] == "accepted":
                    return job, outcome_of(row)
            return job, None
        for known in tx.execute(
            "SELECT * FROM jobs WHERE core_key = ? AND policy_key = ? AND state = 'accepted' ORDER BY id",
            (core_key, policy_key),
        ):
            outcome = outcome_of(known)
            if satisfies(unit, unit_of(known), outcome):
                return known["id"], outcome
        cursor = tx.execute(
            "INSERT INTO jobs (run, unit_key, core_key, policy_key, unit, policy, mode, memory_bytes, height, state, "
            "wanted, created_at, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 0, ?, ?)",
            (
                run,
                unit_key,
                core_key,
                policy_key,
                unit.to_canonical().decode("utf-8"),
                policy.to_canonical().decode("utf-8"),
                policy.mode,
                self._memory_needed(tx, unit),
                height,
                now,
                now,
            ),
        )
        job = int(cursor.lastrowid or 0)
        if self._already_public(tx, core_key, job):
            self._send_to_review(tx, job, "dispute")  # volunteers could only copy, so this machine finds out itself
        else:
            self._evaluate(tx, job)
        return job, None

    @staticmethod
    def _sizes(tx: sqlite3.Connection, unit: Unit) -> dict[str, int]:
        """Of the kernel and every input file. All of them are public by the time that a unit exists."""
        digests = json.dumps([unit.kernel, *unit.files.values()])
        rows = tx.execute(
            "SELECT digest, size FROM public_blobs WHERE digest IN (SELECT value FROM json_each(?))", (digests,)
        )
        return {row["digest"]: row["size"] for row in rows}

    def _memory_needed(self, tx: sqlite3.Connection, unit: Unit) -> int:
        """What a harness sets aside for ``unit``. One that has less would only give the task back."""
        sizes = self._sizes(tx, unit)
        return memory_needed(unit.limits, sizes[unit.kernel], sum(sizes[digest] for digest in set(unit.files.values())))

    def _forget_votes(self, tx: sqlite3.Connection, job: int, *, only_incomplete: bool) -> None:
        """Clear a job's history so that everybody may work on it again."""
        for vote in tx.execute("SELECT * FROM votes WHERE job = ?", (job,)).fetchall():
            if only_incomplete and all(digest in self.blobs for digest in outcome_of(vote).outputs.values()):
                continue
            tx.execute("DELETE FROM votes WHERE id = ?", (vote["id"],))
        tx.execute("DELETE FROM uploads WHERE lease IN (SELECT id FROM leases WHERE job = ?)", (job,))
        tx.execute(
            "UPDATE leases SET state = 'revoked' WHERE job = :job AND id NOT IN (SELECT lease FROM votes WHERE job = :job)",
            {"job": job},
        )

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
                outcome = outcome_of(job)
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
                raise Conflict(f"there is nothing left to cancel, the run has ended: {row['state']}")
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
        """Stop work on a job no run is waiting for any more, or let another run that needs it take it over."""
        heir = row_or_none(tx.execute("SELECT run FROM nodes WHERE job = ? AND state = 'scheduled' LIMIT 1", (job,)))
        if heir is not None:
            tx.execute("UPDATE jobs SET run = ? WHERE id = ?", (heir["run"], job))
            return
        changed = tx.execute(
            "UPDATE jobs SET state = 'cancelled', review = NULL, wanted = 0, changed_at = ? "
            "WHERE id = ? AND state IN ('open', 'review')",
            (self.now(), job),
        ).rowcount
        if changed:
            tx.execute("UPDATE leases SET state = 'revoked' WHERE job = ? AND state = 'active'", (job,))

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
        # An iteration that seemed to have converged did the same work in every further step, so some of these tasks can depend
        # on others of them. With the right outcome they are something else, and start over like everything downstream.
        nodes = [seq for seq in nodes if seq not in downstream]
        # Put these back to where they were just before the wrong outcome arrived. The right one is delivered below.
        undo = "UPDATE nodes SET state = 'scheduled', detail = NULL WHERE run = ? AND seq = ?"
        tx.executemany(undo, [(run, seq) for seq in nodes])
        abandoned = set()
        for seq in downstream:
            row = tx.execute("SELECT state, job FROM nodes WHERE run = ? AND seq = ?", (run, seq)).fetchone()
            if row["state"] == "scheduled":
                abandoned.add(row["job"])
            tx.execute(
                "UPDATE nodes SET state = 'waiting', job = NULL, detail = NULL WHERE run = ? AND seq = ?", (run, seq)
            )
        for seq in downstream:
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
        computed = unit_of(self._job(tx, job))
        for seq in nodes:
            row = tx.execute("SELECT spec FROM nodes WHERE run = ? AND seq = ?", (run, seq)).fetchone()
            needed = resolve(Node.from_json(row["spec"]), RUNTIME_ID, self._upstream(tx, run, seq))
            if not satisfies(needed, computed, outcome):
                # The wrong outcome was within the limits of this task, which may be tighter than those it was computed
                # under. The right one is not, so this task needs an answer of its own.
                tx.execute("UPDATE nodes SET state = 'waiting', job = NULL WHERE run = ? AND seq = ?", (run, seq))
                ready.append(seq)
            else:
                ready += self._complete_node(tx, run, seq, outcome)
        for unneeded in abandoned:
            self._cancel_if_unneeded(tx, unneeded)
        self._schedule(tx, run, ready)
