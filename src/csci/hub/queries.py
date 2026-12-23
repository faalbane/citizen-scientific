"""What anybody may read. Votes on undecided tasks are reported as a count and nothing more.

Compute is reported in *megafuel*, millions of executed instructions, so that totals stay within the integers every JSON
implementation can represent.
"""

from __future__ import annotations

import sqlite3
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from csci.canonical import parse_json
from csci.hub.core import RECENTLY_SEEN_SECONDS, Hub, Missing, NotFound
from csci.hub.db import row_or_none
from csci.model import Manifest, Outcome

PAGE: Final = 500

Json = dict[str, Any]

# How well accepted results are supported, from strongest to weakest. Of these, "pending" ones are still going to be
# re-executed by the hub, and "doubted" ones because somebody who vouched for them was caught lying.
_EVIDENCE: Final = (
    "count(*) FILTER (WHERE j.audited) AS audited, "
    "count(*) FILTER (WHERE NOT j.audited AND j.mode = 'certificate') AS certified, "
    "count(*) FILTER (WHERE NOT j.audited AND j.mode = 'quorum') AS voted, "
    "count(*) FILTER (WHERE EXISTS (SELECT 1 FROM audits a WHERE a.job = j.id)) AS pending, "
    "count(*) FILTER (WHERE EXISTS (SELECT 1 FROM audits a WHERE a.job = j.id AND a.priority >= 2)) AS doubted"
)

# Where a task stands, in one letter, so that a page can redraw thousands of tasks without fetching them all again. A task
# is in progress (p) from the first time somebody takes it, also while it lies between two volunteers. Being checked (c)
# means that the hub's own computer has to do something before the task can continue.
_PROGRESS: Final = (
    "CASE n.state WHEN 'waiting' THEN 'w' WHEN 'done' THEN 'd' WHEN 'failed' THEN 'f' WHEN 'skipped' THEN 's' "
    "WHEN 'cancelled' THEN 'x' ELSE CASE WHEN j.state = 'review' THEN 'c' "
    "WHEN EXISTS (SELECT 1 FROM votes v WHERE v.job = j.id AND v.verdict != 'void') THEN 'p' "
    "WHEN EXISTS (SELECT 1 FROM leases l WHERE l.job = j.id AND l.state = 'active') THEN 'p' ELSE 'w' END END"
)


def stats(hub: Hub) -> Json:
    with hub.db.read() as tx:
        jobs = {row["state"]: row["n"] for row in tx.execute("SELECT state, count(*) AS n FROM jobs GROUP BY state")}
        runs = {row["state"]: row["n"] for row in tx.execute("SELECT state, count(*) AS n FROM runs GROUP BY state")}
        people = tx.execute(
            "SELECT count(*) AS total, count(*) FILTER (WHERE seen_at > ? AND status = 'active') AS active, "
            "coalesce(sum(accepted), 0) AS accepted, coalesce(sum(megafuel), 0) AS megafuel FROM workers",
            (hub.now() - RECENTLY_SEEN_SECONDS,),
        ).fetchone()
        evidence = tx.execute(
            f"SELECT {_EVIDENCE} FROM (SELECT DISTINCT j.id, j.mode, j.audited FROM jobs j WHERE j.state = 'accepted') j"
        ).fetchone()
        return {
            "runs": {
                state: runs.get(state, 0) for state in ("running", "succeeded", "failed", "cancelled", "retracted")
            },
            "tasks": {state: jobs.get(state, 0) for state in ("open", "review", "accepted", "failed", "cancelled")},
            "volunteers": {"total": people["total"], "active": people["active"]},
            "results": people["accepted"],
            "megafuel": people["megafuel"],
            "evidence": dict(evidence),
            "audits_waiting": tx.execute("SELECT count(*) FROM audits").fetchone()[0],
            "needs_operator": hub.needs_operator(),
            "log_size": hub.log.size(tx),
            "retracted": tx.execute("SELECT count(*) FROM retracted").fetchone()[0],
        }


def _run_row(row: sqlite3.Row) -> Json:
    return {
        "id": row["id"],
        "name": row["name"],
        "title": row["title"],
        "state": row["state"],
        "detail": row["detail"],
        "submitter": row["submitter"],
        "tasks": row["total"],
        "done": row["done"],
        "created_at": int(row["created_at"]),
        "finished_at": None if row["finished_at"] is None else int(row["finished_at"]),
    }


_RUNS: Final = "SELECT r.*, (SELECT count(*) FROM nodes n WHERE n.run = r.id AND n.state = 'done') AS done FROM runs r "


def runs(hub: Hub) -> Json:
    with hub.db.read() as tx:
        return {"runs": [_run_row(row) for row in tx.execute(_RUNS + "ORDER BY r.seq DESC LIMIT 100")]}


def _known_run(tx: sqlite3.Connection, run: str) -> sqlite3.Row:
    row = row_or_none(tx.execute(_RUNS + "WHERE r.id = ?", (run,)))
    if row is None:
        raise NotFound(f"no run {run[:80]}")
    return row


@lru_cache(maxsize=256)
def _about(manifest_file: Path) -> Json:
    """The descriptive part of a manifest. Cached, because a large manifest takes a second to read and never changes."""
    try:
        manifest = Manifest.from_json(manifest_file.read_bytes())
    except OSError as exc:
        raise Missing("the description of this computation is missing from the hub's disk") from exc
    return {
        "description": manifest.description,
        "url": manifest.url,
        "contact": manifest.contact,
        "license": manifest.license,
        "kernels": {
            name: {"digest": info.digest, "source": info.source} for name, info in sorted(manifest.kernels.items())
        },
    }


def run(hub: Hub, run_id: str) -> Json:
    """One computation: progress, who contributed, and where its results are."""
    with hub.db.read() as tx:
        row = _known_run(tx, run_id)
        about = _about(hub.blobs.path(row["manifest"]))
        states = {
            item["state"]: item["n"]
            for item in tx.execute("SELECT state, count(*) AS n FROM nodes WHERE run = ? GROUP BY state", (run_id,))
        }
        progress = tx.execute(
            f"SELECT {_PROGRESS} FROM nodes n LEFT JOIN jobs j ON j.id = n.job WHERE n.run = ? ORDER BY n.seq",
            (run_id,),
        )
        letters = "".join(item[0] for item in progress)
        evidence = tx.execute(
            f"SELECT {_EVIDENCE} FROM (SELECT DISTINCT j.id, j.mode, j.audited FROM nodes n JOIN jobs j ON j.id = n.job "
            "WHERE n.run = ? AND n.state = 'done') j",
            (run_id,),
        ).fetchone()
        earlier = tx.execute(
            "SELECT count(*) FROM nodes n JOIN jobs j ON j.id = n.job WHERE n.run = ? AND n.state = 'done' AND j.receipt < ?",
            (run_id, row["log_index"]),
        ).fetchone()[0]
        results = [
            {"node": item["id"], "receipt": item["receipt"], "outputs": _outputs(tx, item["outcome"])}
            for item in tx.execute(
                "SELECT n.id, j.receipt, j.outcome FROM nodes n JOIN jobs j ON j.id = n.job WHERE n.run = :run "
                "AND n.state = 'done' AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.run = :run AND e.parent = n.seq) "
                "ORDER BY n.seq LIMIT :limit",
                {"run": run_id, "limit": PAGE},
            )
        ]
        return {
            **_run_row(row),
            **about,
            "manifest": row["manifest"],
            "log_index": row["log_index"],
            "known_before": earlier,  # results that were in the log already when this was submitted
            "states": states,
            "progress": letters,
            "evidence": dict(evidence),
            "results": results,
        }


def _outputs(tx: sqlite3.Connection, outcome: str) -> Json:
    found = {}
    for name, digest in Outcome.from_wire(parse_json(outcome)).outputs.items():
        size = row_or_none(tx.execute("SELECT size FROM public_blobs WHERE digest = ?", (digest,)))
        found[name] = {"digest": digest, "size": size["size"] if size is not None else None}
    return found


def nodes(hub: Hub, run_id: str, offset: int) -> Json:
    """A page of tasks in topological order. Parents are given as positions, so clients can draw the graph."""
    with hub.db.read() as tx:
        row = _known_run(tx, run_id)
        page = tx.execute(
            "SELECT n.*, j.state AS job_state, j.receipt, j.audited, j.outcome, "
            f"{_PROGRESS} AS progress, "
            "json_extract(n.spec, '$.policy.mode') AS mode, json_extract(n.spec, '$.policy.quorum') AS quorum, "
            "(SELECT count(*) FROM votes v WHERE v.job = n.job AND v.verdict != 'void') AS votes, "
            "(SELECT count(*) FROM leases l WHERE l.job = n.job AND l.state = 'active') AS active "
            "FROM nodes n LEFT JOIN jobs j ON j.id = n.job WHERE n.run = ? AND n.seq >= ? ORDER BY n.seq LIMIT ?",
            (run_id, offset, PAGE),
        ).fetchall()
        items = []
        for node in page:
            parents = tx.execute(
                "SELECT parent FROM edges WHERE run = ? AND child = ? ORDER BY parent", (run_id, node["seq"])
            )
            settled = node["state"] in ("done", "failed") and node["outcome"] is not None
            items.append(
                {
                    "id": node["id"],
                    "seq": node["seq"],
                    "height": node["height"],
                    "parents": [parent["parent"] for parent in parents],
                    "state": node["state"],
                    "progress": node["progress"],
                    "detail": node["detail"],
                    "verification": node["mode"],
                    "quorum": node["quorum"],
                    "votes": node["votes"],
                    "active": node["active"],
                    "checking": node["job_state"] == "review",
                    "receipt": node["receipt"] if settled else None,
                    "audited": bool(node["audited"]) if settled else False,
                    "outputs": _outputs(tx, node["outcome"]) if settled else {},
                }
            )
        following = offset + len(items)
        return {"total": row["total"], "nodes": items, "next": following if following < row["total"] else None}


def _worker_row(row: sqlite3.Row, now: float) -> Json:
    return {
        "id": row["id"],
        "name": row["name"],
        "platform": row["platform"],
        "status": row["status"],
        "accepted": row["accepted"],
        "rejected": row["rejected"],
        "megafuel": row["megafuel"],
        "active": now - row["seen_at"] < RECENTLY_SEEN_SECONDS,
        "joined_at": int(row["created_at"]),
    }


def workers(hub: Hub) -> Json:
    """The leaderboard."""
    with hub.db.read() as tx:
        rows = tx.execute("SELECT * FROM workers ORDER BY accepted DESC, megafuel DESC, created_at, id LIMIT 100")
        return {"workers": [_worker_row(row, hub.now()) for row in rows]}


def worker(hub: Hub, worker_id: str) -> Json:
    with hub.db.read() as tx:
        row = row_or_none(tx.execute("SELECT * FROM workers WHERE id = ?", (worker_id,)))
        if row is None:
            raise NotFound("no such volunteer")
        rank = tx.execute("SELECT count(*) + 1 FROM workers WHERE accepted > ?", (row["accepted"],)).fetchone()[0]
        return {**_worker_row(row, hub.now()), "status_reason": row["status_reason"], "rank": rank}


def contributors(hub: Hub, run_id: str) -> Json:
    """Everybody whose accepted results went into a run, for the acknowledgements."""
    with hub.db.read() as tx:
        _known_run(tx, run_id)
        rows = tx.execute(
            "SELECT w.id, w.name, count(DISTINCT v.job) AS results FROM nodes n JOIN votes v ON v.job = n.job "
            "JOIN workers w ON w.id = v.worker WHERE n.run = ? AND n.state = 'done' AND v.verdict = 'accepted' "
            "GROUP BY w.id ORDER BY results DESC, w.name, w.id",
            (run_id,),
        )
        return {"contributors": [dict(row) for row in rows]}


def recent(hub: Hub) -> Json:
    """The latest entries of the transparency log, in brief."""
    with hub.db.read() as tx:
        gone = set(hub.log.retracted(tx))
        entries = []
        for row in tx.execute("SELECT idx, kind, entry FROM log ORDER BY idx DESC LIMIT 25"):
            entry = parse_json(row["entry"])
            brief: Json = {"index": row["idx"], "kind": row["kind"], "retracted": row["idx"] in gone}
            if row["kind"] == "accept":
                brief |= {
                    "method": entry["claims"]["method"],
                    "status": entry["outcome"]["status"],
                    "votes": len(entry["votes"]),
                    "dissent": len(entry["dissent"]),
                    "at": entry["claims"]["accepted_at"],
                }
            elif row["kind"] == "run":
                brief |= {"run": entry["run"], "at": entry["submitted_at"]}
            else:
                brief |= {"refers_to": entry["index"], "at": entry.get("audited_at", entry.get("retracted_at"))}
            entries.append(brief)
        return {"entries": entries}
