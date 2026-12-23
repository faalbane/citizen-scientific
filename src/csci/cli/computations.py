"""Commands for computations on a hub: ``submit``, ``status``, ``logs``, ``results`` and ``cancel``."""

from __future__ import annotations

import argparse
import math
import re
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Final

from csci import __version__
from csci.blobs import BlobStore
from csci.bundle import MAX_BLOB_BYTES
from csci.cli.authoring import load
from csci.cli.console import Console
from csci.cli.errors import BAD, FINE, INTERRUPTED, CliError
from csci.cli.outputs import STREAMS, OutputFile, left_over, save
from csci.cli.session import connected
from csci.cli.values import format_size, format_time, plural
from csci.client import HubClient, HubRefused, HubUnreachable, printable
from csci.dag import Plan
from csci.evidence import Submission
from csci.identity import short_id
from csci.model import CertificatePolicy
from csci.protocol import HubInfo, SubmitReply, SubmitRequest
from csci.sdk import Graph

UPLOADS_AT_A_TIME: Final = 8
UPLOAD_ATTEMPTS: Final = 60
LONGEST_POLL_SECONDS: Final = 15.0
MAX_LISTED: Final = 20

# The share of all work that somebody with a handful of computers might hold, and the risk from which on it is mentioned.
ASSUMED_COLLUSION: Final = 0.02
RISK_WORTH_MENTIONING: Final = 0.1

Json = dict[str, Any]


# --- csci submit ----------------------------------------------------------------------------------------


def submit(args: argparse.Namespace, console: Console) -> int:
    graph, plan = load(args)
    with connected(args, console, signed=True) as (client, info):
        _check_limits(plan, info)
        _describe(console, graph, plan, f"{info.name} ({client.url})")
        if not args.yes and not console.confirm("Submit?"):
            raise CliError("nothing was submitted. Use --yes to submit without being asked.")
        try:
            run = submit_graph(client, graph, console.progress)
        except HubRefused as refusal:
            if refusal.status != 403:
                raise
            assert client.identity is not None
            raise CliError(
                f"{info.name} does not accept computations signed with your key yet. Ask its operator to run this, with the "
                f"hub's directory for DIR:\n  csci hub authorize DIR {client.identity.id}"
            ) from refusal
        option = "" if args.hub is None else f" --hub {client.url}"
        console.say(f"Run        {run}")
        console.say(f"Dashboard  {client.url}/")
        console.say(f"Progress   csci status {run}{option}")
        console.say(f"Results    csci results {run}{option} -o {run}")
        return _follow(client, run, console) if args.wait else FINE


def _check_limits(plan: Plan, hub: HubInfo) -> None:
    """The hub would say so as well, but only after everything was uploaded."""
    for node in plan.nodes.values():
        programs = [(f"task {node.id}", node.limits)]
        if isinstance(node.policy, CertificatePolicy):
            programs.append((f"the checker of task {node.id}", node.policy.checker.limits))
        for program, limits in programs:
            if limits.fuel > hub.max_fuel:
                raise CliError(
                    f"{program} may use {limits.fuel:.1e} fuel, and {hub.name} accepts up to {hub.max_fuel:.1e}. Split the "
                    "work into smaller tasks."
                )
            if limits.memory_bytes > hub.max_memory_bytes:
                raise CliError(
                    f"{program} may use {format_size(limits.memory_bytes)} of memory, and {hub.name} accepts up to "
                    f"{format_size(hub.max_memory_bytes)}."
                )


def _describe(console: Console, graph: Graph, plan: Plan, hub: str) -> None:
    """Everything worth knowing before saying yes."""
    checks = Counter(
        "a checker program" if isinstance(node.policy, CertificatePolicy) else f"a quorum of {node.policy.quorum}"
        for node in plan.nodes.values()
    )
    size = format_size(sum(map(len, graph.blobs.values())))
    console.say(plan.manifest.title, "bold")
    console.say(f"  {plural(len(plan.order), 'task')}, {plural(len(graph.blobs), 'file')} of {size} in total")
    for check, count in checks.items():
        console.say(f"  {plural(count, 'task')} verified by {check}")
    console.say(f"  for {hub}")
    warning = risk_warning(plan)
    if warning:
        console.warn(warning)
    console.explain(
        "The kernels, arguments, inputs and results will be public, and will stay public: a hub's log cannot be edited."
    )


def collusion_risk(share: float, quorum: int, tasks: int) -> float:
    """The probability that at least one of ``tasks`` false results is agreed on, if nobody checks.

    Suppose volunteers who lie together do ``share`` of all work. A task is theirs if all ``quorum`` copies of it happen to be
    handed to them, which has the probability ``share ** quorum``. All of the tasks escape that with the probability
    ``(1 - share ** quorum) ** tasks``.

    The hub's audits are left out. They make lying risky, but somebody who lies once and is lucky may never be found out.
    """
    return 1 - (1 - share**quorum) ** tasks


def risk_warning(plan: Plan) -> str:
    """One sentence about :func:`collusion_risk`, if it is high enough to matter for this graph."""
    policies = [node.policy for node in plan.nodes.values()]
    sizes = Counter(policy.quorum for policy in policies if not isinstance(policy, CertificatePolicy))
    risk = 1 - math.prod(1 - collusion_risk(ASSUMED_COLLUSION, quorum, tasks) for quorum, tasks in sizes.items())
    if risk <= RISK_WORTH_MENTIONING:
        return ""
    return (
        f"if volunteers who lie together did {ASSUMED_COLLUSION:.0%} of the work, chance alone would let them agree on a false "
        f"result with a probability of {risk:.0%}, and with some effort they get further. Consider "
        f"quorum({max(3, min(sizes) + 1)}), ask the operator for more audits, and check the finished run with "
        "csci verify --replay all."
    )


def submit_graph(client: HubClient, graph: Graph, on_progress: Callable[[str], None] = lambda _: None) -> str:
    """Upload what the hub lacks, sign the computation and hand it in. Returns the id of the run."""
    assert client.identity is not None
    manifest = graph.manifest()
    _upload_missing(client, graph.blobs, on_progress)
    submission = Submission(hub=client.hub, manifest=manifest.digest)
    signature = client.identity.sign_object("submission", submission.to_wire())
    reply = client.post("/v1/runs", SubmitRequest(manifest=manifest, signature=signature))
    return SubmitReply.from_wire(reply).run


def _upload_missing(client: HubClient, blobs: Mapping[str, bytes], on_progress: Callable[[str], None]) -> None:
    cancel = threading.Event()
    with ThreadPoolExecutor(UPLOADS_AT_A_TIME) as pool:

        def push(digest: str, data: bytes) -> None:
            if not client.has_public(digest):
                _upload(client, data, cancel)

        try:
            for count, _ in enumerate(pool.map(push, blobs.keys(), blobs.values()), 1):
                on_progress(f"uploaded {count} of {plural(len(blobs), 'file')}")
        except BaseException:  # above all Ctrl-C, which should not have to wait for a gigabyte that is on its way
            cancel.set()
            pool.shutdown(wait=False, cancel_futures=True)
            raise


def _upload(client: HubClient, data: bytes, cancel: threading.Event) -> None:
    for attempt in range(UPLOAD_ATTEMPTS):
        try:
            client.upload("/v1/blobs", data, cancel)
            return
        except HubRefused as refusal:
            if refusal.status != 429 or attempt == UPLOAD_ATTEMPTS - 1:
                raise
            time.sleep(1)  # too many requests at once from this network


def _follow(client: HubClient, run: str, console: Console) -> int:
    """Wait until a run has ended."""
    delay = 1.0
    try:
        while True:
            try:
                summary = client.get_json(f"/v1/runs/{run}")
                if summary["state"] != "running":
                    break
                console.progress(f"{summary['done']:,} of {summary['tasks']:,} tasks done")
            except HubUnreachable as exc:
                console.progress(f"{exc}; trying again")  # the computation goes on without us
            time.sleep(delay)
            delay = min(delay * 1.5, LONGEST_POLL_SECONDS)
    except KeyboardInterrupt:
        console.note(f"No longer waiting. {run} continues on the hub.")
        return INTERRUPTED
    detail = f": {summary['detail']}" if summary["detail"] else ""
    console.say(f"{run} {summary['state']}{detail}", "green" if summary["state"] == "succeeded" else "red")
    return FINE if summary["state"] == "succeeded" else BAD


# --- csci status ----------------------------------------------------------------------------------------


def status(args: argparse.Namespace, console: Console) -> int:
    with connected(args, console) as (client, info):
        stats = client.get_json("/v1/stats")
        if args.run is None:
            runs = client.get_json("/v1/runs")["runs"]
            if args.json:
                console.json({"hub": info.to_wire(), "stats": stats, "runs": runs})
            else:
                _show_hub(console, f"{info.name} ({client.url})", stats, runs)
            return FINE
        summary = client.get_json(f"/v1/runs/{args.run}")
        # Listing every task takes a while for large runs, and there is nothing to explain about one that succeeded.
        nodes = [] if summary["state"] == "succeeded" else list(_nodes(client, args.run))
    waiting = _waiting_for(nodes) if summary["state"] == "running" else {}
    failed = [{"task": node["id"], "detail": node["detail"]} for node in nodes if node["state"] == "failed"]
    if args.json:
        console.json({**summary, "waiting_for": waiting, "failed": failed})
    else:
        _show_run(console, summary, waiting, failed)
        if summary["state"] == "running":
            _show_obstacles(console, stats)
    return FINE


def _show_hub(console: Console, hub: str, stats: Json, runs: list[Json]) -> None:
    volunteers, tasks = stats["volunteers"], stats["tasks"]
    console.say(hub, "bold")
    console.say(f"Volunteers  {volunteers['active']:,} active in the last ten minutes, {volunteers['total']:,} in all")
    console.say(
        f"Tasks       {tasks['accepted']:,} accepted, {tasks['open']:,} open, {tasks['review']:,} being checked by the hub"
    )
    console.say(f"Evidence    {_evidence(stats['evidence'])}")
    _show_obstacles(console, stats)
    console.say()
    if not runs:
        console.say("No computations yet.")
        return
    console.table(
        [printable(run["id"]), run["state"], f"{run['done']:,} of {run['tasks']:,}", printable(run["title"], 80)]
        for run in runs
    )


def _show_run(console: Console, summary: Json, waiting: Mapping[str, int], failed: list[Json]) -> None:
    console.say(f"{summary['id']}: {summary['title']}", "bold")
    share = summary["done"] / summary["tasks"]
    detail = f" ({summary['detail']})" if summary["detail"] else ""
    console.say(
        f"State      {summary['state']}{detail}", "red" if summary["state"] in ("failed", "retracted") else "plain"
    )
    console.say(f"Progress   {summary['done']:,} of {summary['tasks']:,} tasks done ({share:.0%})")
    console.say(f"Tasks      {', '.join(f'{count:,} {state}' for state, count in sorted(summary['states'].items()))}")
    console.say(f"Evidence   {_evidence(summary['evidence'])}")
    console.say(f"Submitted  {format_time(summary['created_at'])} by {short_id(summary['submitter'])}")
    for index, (reason, count) in enumerate(waiting.items()):
        console.say(f"{'' if index else 'Waiting':<9}  {plural(count, 'task')} for {reason}")
    if failed:
        console.say("Failed", "red")
    for item in failed[:MAX_LISTED]:
        console.say(f"  {item['task']}: {item['detail']}")
    if len(failed) > MAX_LISTED:
        console.say(f"  ... and {len(failed) - MAX_LISTED:,} more; --json lists them all")
    if failed:
        console.say(f"csci logs {summary['id']} TASK shows what a failed task printed.")


def _evidence(evidence: Mapping[str, int]) -> str:
    """How well the accepted results are supported, and how many of them the hub is going to check again."""
    support = f"{evidence['audited']:,} audited, {evidence['certified']:,} certified, {evidence['voted']:,} voted"
    return f"{support}; {evidence['pending']:,} pending, {evidence['doubted']:,} doubted"


def _show_obstacles(console: Console, stats: Json) -> None:
    """Reasons for standing still that have nothing to do with a particular run."""
    if stats["volunteers"]["active"] == 0 and stats["tasks"]["open"]:
        console.warn("there is work to do, but no volunteer has been active in the last ten minutes.")
    if stats["needs_operator"]:
        console.warn("the hub has overruled too many volunteers in one day and waits for its operator to have a look.")


def _waiting_for(nodes: Iterable[Json]) -> dict[str, int]:
    """What the unfinished tasks of a run are waiting for, and how many of them."""
    reasons: Counter[str] = Counter()
    for node in nodes:
        if node["state"] == "waiting":
            reasons["the results of other tasks"] += 1
        elif node["state"] == "scheduled":
            if node["checking"]:
                reasons["the hub to check a result"] += 1
            elif node["active"]:
                reasons["a volunteer who is computing now"] += 1
            elif node["votes"]:
                reasons["another volunteer to confirm a result"] += 1
            else:
                reasons["a volunteer"] += 1
    return dict(reasons)


def _nodes(client: HubClient, run: str) -> Iterator[Json]:
    """Every task of a run, as the hub describes it."""
    offset: int | None = 0
    while offset is not None:
        page = client.get_json(f"/v1/runs/{run}/nodes/{offset}")
        yield from page["nodes"]
        offset = page["next"]


def _output_files(node: Json) -> list[OutputFile]:
    outputs = sorted(node["outputs"].items())
    return [OutputFile(node["id"], name, output["digest"], output["size"] or 0) for name, output in outputs]


# --- csci logs ------------------------------------------------------------------------------------------


def logs(args: argparse.Namespace, console: Console) -> int:
    with connected(args, console) as (client, _):
        node = next((node for node in _nodes(client, args.run) if node["id"] == args.task), None)
        if node is None:
            raise CliError(f"{args.run} has no task {args.task}.")
        if node["detail"]:
            console.note(f"{args.task} {node['state']}: {node['detail']}")
        files = [file for name in STREAMS for file in _output_files(node) if file.name == name]
        if not files:
            raise CliError(_why_no_logs(node))
        with tempfile.TemporaryDirectory(prefix="csci-logs-") as scratch:
            store = BlobStore(Path(scratch))
            for file in files:
                client.download(file.digest, store, MAX_BLOB_BYTES)
                console.say(
                    f"{file.name}  ({f'{format_size(file.size)}, {file.digest}' if file.size else 'empty'})", "bold"
                )
                console.block(store.get(file.digest).decode("utf-8", "replace"))
    return FINE


def _why_no_logs(node: Json) -> str:
    if node["outputs"]:
        kept = ", ".join(sorted(node["outputs"]))
        return f"{node['id']} is verified by a checker that covers only {kept}. Nothing else it wrote was kept."
    if node["state"] in ("waiting", "scheduled"):
        return f"{node['id']} is not settled yet. What it printed becomes public together with its result."
    return (
        f"the hub has no output of {node['id']}, which is {node['state']}. Use csci run with your graph to compute it here "
        "and see everything it and its checker print."
    )


# --- csci results ---------------------------------------------------------------------------------------


def results(args: argparse.Namespace, console: Console) -> int:
    with connected(args, console) as (client, info):
        summary = client.get_json(f"/v1/runs/{args.run}")
        if summary["state"] == "retracted":
            raise CliError(f"the results of {args.run} have been retracted: {summary['detail']}.", BAD)
        final = _final_nodes(_nodes(client, args.run))
        done = [node for node in final if node["state"] == "done"]
        files = [file for node in done for file in _output_files(node) if not file.is_noise]
        contributors = client.get_json(f"/v1/runs/{args.run}/contributors")["contributors"]
        args.output.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="csci-results-") as scratch:
            store = BlobStore(Path(scratch))
            for count, file in enumerate(files, 1):
                console.progress(f"downloading file {count} of {len(files)}")
                client.download(file.digest, store, MAX_BLOB_BYTES)
            for path in save(store, files, args.output):
                console.say(str(path))
    if warning := left_over(args.output, files):
        console.warn(warning)
    thanks = args.output / "CONTRIBUTORS.md"
    thanks.write_text(_acknowledgement(summary, info.name, client.url, contributors), encoding="utf-8")
    console.say(str(thanks))
    _warn_about_support(console, args.run, summary["evidence"])
    if len(done) < len(final):
        console.warn(f"{args.run} is {summary['state']}. Only {len(done):,} of {len(final):,} final results exist.")
        return BAD
    return FINE


def _final_nodes(nodes: Iterable[Json]) -> list[Json]:
    """The tasks that no other task reads from."""
    listed = list(nodes)
    needed = {parent for node in listed for parent in node["parents"]}
    return [node for node in listed if node["seq"] not in needed]


def _warn_about_support(console: Console, run: str, evidence: Mapping[str, int]) -> None:
    doubted, pending = evidence["doubted"], evidence["pending"] - evidence["doubted"]
    if doubted:
        console.warn(
            f"{plural(doubted, 'result')} behind this run came from a volunteer who was caught returning false results. The hub "
            f"is computing them again: look at csci status {run} before you rely on them."
        )
    if pending:
        console.warn(
            f"the hub still wants to audit {plural(pending, 'result')} behind this run, and will retract what turns out to be "
            f"wrong. csci status {run} shows when it is done."
        )


def _acknowledgement(summary: Json, hub: str, url: str, contributors: list[Json]) -> str:
    """Markdown to paste into a paper or a web page."""
    people = [(_markdown(person["name"]), int(person["results"]), short_id(person["id"])) for person in contributors]
    names = ", ".join(name for name, _, _ in people)
    thanks = f"We thank the volunteers who computed these results: {names}." if people else "No volunteer was involved."
    rows = "".join(f"| {name} | {count:,} | {identity} |\n" for name, count, identity in people)
    return (
        f"# Contributors\n\n{thanks}\n\n"
        f"{_markdown(summary['title'])}: run {summary['id']} on {_markdown(hub)} (<{url}>), computed with Citizen Scientific "
        f"(csci) {__version__}.\n\n"
        f"| Volunteer | Accepted results | Key |\n| --- | ---: | --- |\n{rows}"
    )


def _markdown(text: str) -> str:
    """Names are chosen by strangers. Keep them from adding links or markup to somebody's paper."""
    return re.sub(r"([\\`*_\[\]<>|~&$:.])", r"\\\1", printable(text))


# --- csci cancel ----------------------------------------------------------------------------------------


def cancel(args: argparse.Namespace, console: Console) -> int:
    with connected(args, console, signed=True) as (client, _):
        try:
            client.post(f"/v1/runs/{args.run}/cancel")
        except ValueError as exc:
            raise CliError(f"{args.run} cannot be cancelled: {exc}.") from exc
    console.say(f"Cancelled {args.run}. Results that were already accepted stay public.")
    return FINE
