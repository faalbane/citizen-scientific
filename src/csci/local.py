"""Run a whole graph on this machine, without a hub.

Goes through the same planner, resolver and sandbox as a distributed run, so every digest it reports is the digest
volunteers will report. Develop here, then submit.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Final, Literal

from csci.blobs import BlobStore
from csci.dag import MissingOutput, Plan, checker_unit, resolve
from csci.model import CertificatePolicy, Node, Outcome, Unit
from csci.runtime import sandbox
from csci.runtime.engine import Diagnostics
from csci.runtime.errors import HostError

DEFAULT_WALL_SECONDS: Final = 24 * 3600.0


@dataclass(frozen=True)
class NodeResult:
    """What happened to one task."""

    node: str
    state: Literal["done", "failed", "skipped"]
    detail: str
    unit: Unit | None = None
    outcome: Outcome | None = None
    wall_seconds: float = 0.0
    message: str = ""  # the last words of a kernel or checker that failed
    hints: Diagnostics | None = None


def execute_unit(
    unit: Unit,
    blobs: BlobStore,
    *,
    wall_seconds: float,
    cancel: threading.Event | None = None,
    cache: sandbox.CompileCache | None = None,
) -> sandbox.SandboxResult:
    """Run ``unit`` in the sandbox with inputs from ``blobs`` and store its outputs there."""
    files = {path: blobs.get(digest) for path, digest in unit.files.items()}
    result = sandbox.run(unit, blobs.get(unit.kernel), files, wall_seconds=wall_seconds, cancel=cancel, cache=cache)
    for data in result.execution.outputs.values():
        blobs.put(data)
    return result


def describe_failure(outcome: Outcome) -> str:
    if outcome.reason == "exit":
        return f"exited with status {outcome.exit_code}"
    return outcome.reason.replace("_", " ").replace("trap:", "crashed: ")


def last_words(stderr: bytes, lines: int = 5) -> str:
    """The end of a program's error output, safe to print."""
    text = stderr[-4000:].decode("utf-8", "replace").strip().splitlines()[-lines:]
    return "\n".join("".join(char if char.isprintable() else " " for char in line)[:300] for line in text)


def _run_node(
    node: Node,
    unit: Unit,
    blobs: BlobStore,
    wall_seconds: float,
    cancel: threading.Event,
    cache: sandbox.CompileCache | None,
) -> NodeResult:
    try:
        result = execute_unit(unit, blobs, wall_seconds=wall_seconds, cancel=cancel, cache=cache)
        outcome, seconds, hints = result.execution.outcome, result.wall_seconds, result.execution.diagnostics
        if outcome.status != "ok":
            message = last_words(result.execution.outputs["stderr"])
            return NodeResult(node.id, "failed", describe_failure(outcome), unit, outcome, seconds, message, hints)
        if isinstance(node.policy, CertificatePolicy):
            outcome = outcome.certified(node.policy.outputs)
            if outcome.status != "ok":
                expected = ", ".join(node.policy.outputs)
                return NodeResult(node.id, "failed", f"did not produce {expected}", unit, outcome, seconds, "", hints)
            check_unit = checker_unit(unit, node.policy, outcome, secrets.token_hex(32))
            check = execute_unit(check_unit, blobs, wall_seconds=wall_seconds, cancel=cancel, cache=cache)
            verdict = check.execution.outcome
            if verdict.status != "ok":
                detail = f"the checker rejected the output ({describe_failure(verdict)})"
                message = last_words(check.execution.outputs["stderr"])
                return NodeResult(node.id, "failed", detail, unit, outcome, seconds, message, hints)
        return NodeResult(node.id, "done", "ok", unit, outcome, seconds, "", hints)
    except HostError as exc:
        return NodeResult(node.id, "failed", str(exc), unit)


def run_graph(
    plan: Plan,
    blobs: BlobStore,
    *,
    jobs: int = 1,
    wall_seconds: float = DEFAULT_WALL_SECONDS,
    cache: sandbox.CompileCache | None = None,
    on_result: Callable[[NodeResult], None] = lambda _: None,
) -> dict[str, NodeResult]:
    """Execute every task of ``plan``. A failed task skips its dependents; unrelated branches carry on."""
    results: dict[str, NodeResult] = {}
    outcomes: dict[str, Outcome] = {}
    waiting = {node_id: len(plan.nodes[node_id].dependencies()) for node_id in plan.order}
    ready = sorted((n for n, count in waiting.items() if count == 0), key=lambda n: -plan.height[n])
    running: set[Future[NodeResult]] = set()
    cancel = threading.Event()

    def settle(result: NodeResult) -> None:
        """Record a result and release or skip what depends on it."""
        pending = [result]
        while pending:
            current = pending.pop()
            if current.node in results:
                continue
            results[current.node] = current
            on_result(current)
            if current.state == "done" and current.outcome is not None:
                outcomes[current.node] = current.outcome
            for child in plan.children[current.node]:
                if current.state != "done":
                    pending.append(NodeResult(child, "skipped", f"needs {current.node}"))
                else:
                    waiting[child] -= 1
                    if waiting[child] == 0 and child not in results:
                        ready.append(child)

    with ThreadPoolExecutor(max_workers=max(1, jobs), thread_name_prefix="csci-local") as pool:
        try:
            while ready or running:
                while ready and len(running) < max(1, jobs):
                    node = plan.nodes[ready.pop(0)]
                    try:
                        unit = resolve(node, plan.manifest.runtime, outcomes)
                    except MissingOutput as exc:
                        settle(NodeResult(node.id, "failed", str(exc)))
                        continue
                    running.add(pool.submit(_run_node, node, unit, blobs, wall_seconds, cancel, cache))
                if running:
                    finished, running = wait(running, return_when=FIRST_COMPLETED)
                    for future in finished:
                        settle(future.result())
        except BaseException:
            cancel.set()  # Ctrl-C: stop the sandboxes instead of waiting for them
            raise
    return results
