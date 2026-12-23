"""Pure functions over manifests: validation, ordering and turning nodes into units.

The hub, the local runner and the offline verifier all go through :func:`resolve`, so "what should this node have
computed?" has exactly one answer everywhere.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from csci.model import (
    CHALLENGE_ENV,
    CLAIM_ROOT,
    BlobRef,
    CertificatePolicy,
    Manifest,
    Node,
    Outcome,
    OutputRef,
    Unit,
)


class GraphError(ValueError):
    """The graph cannot be run as written."""


class MissingOutput(Exception):
    """An upstream task succeeded but did not produce a file this node needs."""

    def __init__(self, node: str, output: str) -> None:
        super().__init__(f"task {node!r} did not produce {output!r}")
        self.node = node
        self.output = output


@dataclass(frozen=True)
class Plan:
    """A validated manifest with its structure worked out."""

    manifest: Manifest
    nodes: dict[str, Node]
    order: list[str]  # topological: every node comes after everything it needs
    children: dict[str, list[str]]
    height: dict[str, int]  # tasks on the longest path from here to an end of the graph

    @property
    def sinks(self) -> list[str]:
        """The nodes nothing depends on: the results of the computation."""
        return [node_id for node_id in self.order if not self.children[node_id]]


def plan(manifest: Manifest) -> Plan:
    """Check that ``manifest`` is a well-formed DAG. Linear in its size, and never recursive."""
    nodes: dict[str, Node] = {}
    for node in manifest.nodes:
        if node.id in nodes:
            raise GraphError(f"duplicate task id {node.id!r}")
        nodes[node.id] = node

    known_kernels = {info.digest for info in manifest.kernels.values()}
    parents: dict[str, set[str]] = {}
    children: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    for node in manifest.nodes:
        used = {node.kernel}
        if isinstance(node.policy, CertificatePolicy):
            used.add(node.policy.checker.kernel)
        if not used <= known_kernels:
            raise GraphError(f"task {node.id!r} uses a kernel that is not listed under kernels")
        parents[node.id] = node.dependencies()
        for parent in sorted(parents[node.id]):
            if parent not in nodes:
                raise GraphError(f"task {node.id!r} depends on unknown task {parent!r}")
            children[parent].append(node.id)
        for source in node.files.values():
            if isinstance(source, OutputRef):
                upstream = nodes[source.node].policy
                if isinstance(upstream, CertificatePolicy) and source.output not in upstream.outputs:
                    raise GraphError(
                        f"task {node.id!r} reads {source.output!r} of {source.node!r}, but the checker there only "
                        f"certifies {', '.join(upstream.outputs)}"
                    )

    waiting = {node_id: len(found) for node_id, found in parents.items()}
    order = [node_id for node_id, count in waiting.items() if count == 0]
    for node_id in order:  # grows while we iterate: Kahn's algorithm
        for child in children[node_id]:
            waiting[child] -= 1
            if waiting[child] == 0:
                order.append(child)
    if len(order) != len(nodes):
        stuck = sorted(node_id for node_id, count in waiting.items() if count > 0)
        raise GraphError(f"tasks depend on each other in a cycle, involving {', '.join(stuck[:5])}")

    height: dict[str, int] = {}
    for node_id in reversed(order):
        height[node_id] = 1 + max((height[child] for child in children[node_id]), default=0)
    return Plan(manifest, nodes, order, children, height)


def resolve(node: Node, runtime: str, outcomes: Mapping[str, Outcome]) -> Unit:
    """Turn ``node`` into a concrete unit, given the outcomes of the nodes it depends on."""
    files: dict[str, str] = {}
    for path, source in node.files.items():
        if isinstance(source, BlobRef):
            files[path] = source.blob
        else:
            assert isinstance(source, OutputRef)
            digest = outcomes[source.node].outputs.get(source.output)
            if digest is None:
                raise MissingOutput(source.node, source.output)
            files[path] = digest
    return Unit(runtime=runtime, kernel=node.kernel, args=node.args, env=node.env, files=files, limits=node.limits)


def satisfies(needed: Unit, computed: Unit, outcome: Outcome) -> bool:
    """Whether a result for ``computed`` is also the result for ``needed``.

    They are the same unit, or ``needed`` would certainly have succeeded in the same way under its own limits. The hub reuses
    results by this rule and the verifier accepts them by it.
    """
    if needed == computed:
        return True
    if needed.core_key != computed.core_key or outcome.status != "ok":
        return False
    # A kernel that uses up its fuel to the last unit has failed. How much it used is not known for a certified outcome, and
    # how much it wrote for none: files left in /tmp count, but nobody sees them. Then only a limit at least as high will do.
    wanted, had = needed.limits, computed.limits
    enough_fuel = wanted.fuel >= had.fuel or 0 < outcome.fuel < wanted.fuel
    return enough_fuel and wanted.output_bytes >= had.output_bytes


def checker_unit(unit: Unit, policy: CertificatePolicy, outcome: Outcome, challenge: str) -> Unit:
    """The unit that decides whether the certified ``outcome`` is a valid answer to ``unit``.

    ``challenge`` must be chosen at random by whoever runs the check, after the claim is fixed.
    """
    claims = {f"{CLAIM_ROOT}/{name}": digest for name, digest in outcome.outputs.items()}
    return Unit(
        runtime=unit.runtime,
        kernel=policy.checker.kernel,
        args=policy.checker.args,
        env={CHALLENGE_ENV: challenge},
        files={**unit.files, **claims},
        limits=policy.checker.limits,
    )
