"""Check a finished computation without trusting the volunteers or the hub.

What a check can establish depends on what *this* computer did, so every task ends up at one of these levels:

* ``recomputed``: re-executed here, with exactly the recorded outcome;
* ``rechecked``: its certificate checker was run here again and accepted;
* ``signed``: enough distinct keys signed the outcome. Correct if at least one belongs to an honest volunteer with a
  working computer, but a hub can create keys for free, so this rests on trust;
* ``hub_only``: only the hub vouches for it;
* ``unchecked``: this computer could not run it.

The first two depend on nobody but the reader's own machine, the runtime, and the kernels doing what they are said to do.
That last point is outside csci's reach: it shows that a program was run faithfully, not that it was the right program.
"""

from __future__ import annotations

import random
import secrets
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from csci import merkle
from csci.blobs import BlobError, BlobStore
from csci.bundle import Bundle, BundleError, BundleIndex
from csci.canonical import CanonicalError
from csci.checkpoint import Checkpoint, CheckpointError, retracted_digest
from csci.client import HubClient
from csci.dag import GraphError, MissingOutput, Plan, checker_unit, plan, resolve, satisfies
from csci.evidence import AcceptEntry, LogView, RunEntry, Vote, leaf_data, parse_log_entry
from csci.identity import short_id
from csci.local import execute_unit
from csci.model import CertificatePolicy, Manifest, Outcome, QuorumPolicy, Unit, policy_digest
from csci.runtime.errors import HostError
from csci.runtime.sandbox import CompileCache

Level = Literal["recomputed", "rechecked", "signed", "hub_only", "unchecked"]
LEVELS: Final[tuple[Level, ...]] = ("recomputed", "rechecked", "signed", "hub_only", "unchecked")
INDEPENDENT: Final[frozenset[Level]] = frozenset({"recomputed", "rechecked"})

# How much to re-execute when the user does not say: about a minute on one core of a laptop.
AUTO_REPLAY_FUEL: Final = 5 * 10**10


class VerificationFailed(Exception):
    """The bundle contradicts itself, or this computer got a different result."""


@dataclass(frozen=True)
class FinalOutput:
    task: str
    name: str
    digest: str
    size: int | None


@dataclass
class Report:
    """What was established, in terms of what was actually done."""

    verdict: Literal["proven", "consistent", "unproven", "failed"]
    title: str = ""
    hub: str = ""
    hub_confirmed: bool = False
    log_size: int = 0
    levels: dict[str, Level] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    results: list[FinalOutput] = field(default_factory=list)
    predating: int = 0
    online: bool = False

    @property
    def exit_code(self) -> int:
        """0: nothing contradicts the results and nothing is missing. 1: something is wrong. 2: not established."""
        return {"proven": 0, "consistent": 0, "unproven": 2, "failed": 1}[self.verdict]

    def count(self, *levels: Level) -> int:
        tally = Counter(self.levels.values())
        return sum(tally[level] for level in levels)

    def summary(self) -> str:
        """The verdict in words that claim no more than was checked."""
        if self.verdict == "failed":
            return f"FAILED: {self.problems[0]}"
        total, recomputed, rechecked = len(self.levels), self.count("recomputed"), self.count("rechecked")
        steps = []
        if recomputed:
            steps.append(f"re-executed {recomputed} of {total} tasks and got exactly the recorded results")
        if rechecked:
            steps.append(f"re-ran the checkers of {rechecked} of {total} tasks, which accepted the results")
        done = "This computer " + (" and ".join(steps) or "did not re-execute anything")
        lines = []
        if self.verdict == "proven":
            lines += [
                f"PROVEN HERE. {done}.",
                "This does not depend on the hub or the volunteers being honest. It does depend on this computer, on the csci "
                "runtime, and on the kernels computing what the title claims, which csci cannot judge.",
            ]
        else:
            signed = self.count("signed")
            head = "CONSISTENT, PARTLY ON TRUST" if self.verdict == "consistent" else "NOT ESTABLISHED"
            lines.append(f"{head}. {done}.")
            if signed:
                lines.append(
                    f"{signed} results were not re-executed and rest on volunteers' signatures: each is right if at least one "
                    "of its signers was honest, but nobody can tell from here who holds the signing keys."
                )
            if self.count("hub_only"):
                lines.append(f"{self.count('hub_only')} results rest on the word of the hub alone.")
            if self.count("unchecked"):
                lines.append(f"{self.count('unchecked')} results could not be checked on this computer.")
            if not self.hub_confirmed:
                lines.append(
                    f"The hub's key {short_id(self.hub)} comes from the bundle itself, and anybody can make a hub and "
                    "volunteers. Get the key from the project and pass --hub-key."
                )
            lines.append("To depend on nobody, re-execute everything with --replay all.")
        lines.append(
            f"Covers the hub's log up to entry {self.log_size}"
            + (", which is current." if self.online else "; use --online to look for later retractions.")
        )
        if self.predating:
            lines.append(f"{self.predating} of {total} results already existed before this computation was submitted.")
        return "\n".join(lines)


class _Leaves:
    """Merkle roots of any prefix of the log, from its leaf hashes."""

    def __init__(self, data: bytes) -> None:
        if len(data) % merkle.HASH_SIZE:
            raise VerificationFailed("the list of log hashes is malformed")
        level = [data[start : start + merkle.HASH_SIZE] for start in range(0, len(data), merkle.HASH_SIZE)]
        self.size = len(level)
        self._levels = [level]
        while len(level) > 1:
            level = [merkle.node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
            self._levels.append(level)

    def leaf(self, index: int) -> bytes:
        return self._levels[0][index]

    def view(self, size: int) -> LogView:
        root = merkle.root_hash(size, lambda level, index: self._levels[level][index])
        return LogView(size=size, root="sha256:" + root.hex())


class Verifier:
    """Performs the checks in order. The first contradiction ends it."""

    def __init__(
        self,
        bundle: Bundle,
        scratch: Path,
        *,
        hub_key: str | None = None,
        replay: int | Literal["auto", "all"] = "auto",
        wall_seconds: float = 24 * 3600.0,
        online: HubClient | None = None,
        on_progress: Callable[[str], None] = lambda _: None,
    ) -> None:
        self._bundle = bundle
        self._store = BlobStore(scratch / "blobs")
        self._cache = CompileCache(scratch / "compiled")
        self._hub_key = hub_key
        self._replay = replay
        self._wall_seconds = wall_seconds
        self._online = online
        self._progress = on_progress
        self._report = Report("failed")
        self._sizes: dict[str, int] = {}

    def run(self) -> Report:
        try:
            self._verify()
        except (VerificationFailed, BundleError, CheckpointError, CanonicalError, GraphError, BlobError) as exc:
            self._report.verdict = "failed"
            self._report.problems.insert(0, str(exc))
        except ValidationError as exc:
            first = exc.errors(include_url=False, include_input=False)[0]
            self._report.verdict = "failed"
            where = ".".join(str(part) for part in first["loc"])
            self._report.problems.insert(0, f"malformed evidence at {where}: {first['msg']}")
        return self._report

    def _verify(self) -> None:
        report = self._report
        # 1. Shape. Every blob must be what its name says.
        index = BundleIndex.from_wire(self._bundle.json("bundle.json"))
        self._bundle.unpack_blobs(self._store)

        # 2. The hub's signature on the log, and the log hashes behind it.
        report.hub, report.hub_confirmed = index.hub, self._hub_key == index.hub
        if self._hub_key is not None and not report.hub_confirmed:
            raise VerificationFailed(f"this bundle is from hub {index.hub}, not from {self._hub_key}")
        checkpoint = Checkpoint.verify(self._bundle.read("checkpoint").decode("utf-8", "replace"), index.hub)
        if checkpoint.origin != index.hub:
            raise VerificationFailed("the checkpoint belongs to another log")
        leaves = _Leaves(self._bundle.read("leaves"))
        if leaves.size != checkpoint.size or leaves.view(leaves.size).root != "sha256:" + checkpoint.root.hex():
            raise VerificationFailed("the log hashes do not match the signed checkpoint")
        report.log_size = checkpoint.size

        # 3. Retractions. The hub signed the complete list, so it cannot quietly leave one out.
        if retracted_digest(index.retracted) != checkpoint.retracted:
            raise VerificationFailed("the list of retractions does not match the signed checkpoint")

        # 4. Every entry we rely on is really in the log.
        entries = {}
        for number in self._bundle.entry_indexes:
            entry = parse_log_entry(self._bundle.json(f"entries/{number}.json"))
            if number >= leaves.size or merkle.leaf_hash(leaf_data(entry)) != leaves.leaf(number):
                raise VerificationFailed(f"entry {number} is not in the signed log")
            entries[number] = entry

        # 5. The computation is the one the scientist submitted: nothing renamed, nothing left out.
        manifest = Manifest.from_wire(self._bundle.json("manifest.json"))
        submitted = entries.get(index.run)
        if not isinstance(submitted, RunEntry) or submitted.submission.hub != index.hub or not submitted.is_valid():
            raise VerificationFailed("there is no valid submission for this computation in the log")
        if submitted.submission.manifest != manifest.digest:
            raise VerificationFailed("the computation described here is not the one that was submitted")
        report.title = manifest.title
        graph = plan(manifest)

        # 6. Walk the graph. Each task is derived again from its checked predecessors.
        receipts, units, outcomes = self._derive(graph, index, entries)
        report.predating = sum(1 for node in graph.order if index.nodes[node] < index.run)

        # 7. Who vouches for each result.
        for node_id in graph.order:
            report.levels[node_id] = self._signatures(index, node_id, receipts[node_id], leaves, index.nodes[node_id])

        # 8. See for ourselves.
        self._recheck_certificates(graph, units, receipts)
        self._replay_units(graph, units, outcomes)

        # 9. Anything newer.
        if self._online is not None:
            self._look_online(self._online, checkpoint, index)

        for node_id in graph.sinks:
            for name, digest in sorted(outcomes[node_id].outputs.items()):
                size = self._store.size(digest) if digest in self._store else None
                report.results.append(FinalOutput(node_id, name, digest, size))
        if set(report.levels.values()) <= INDEPENDENT:
            report.verdict = "proven"
        elif report.count("hub_only", "unchecked") or not report.hub_confirmed:
            report.verdict = "unproven"
        else:
            report.verdict = "consistent"

    # --- steps -----------------------------------------------------------------------------------------

    def _derive(
        self, graph: Plan, index: BundleIndex, entries: Mapping[int, object]
    ) -> tuple[dict[str, AcceptEntry], dict[str, Unit], dict[str, Outcome]]:
        receipts: dict[str, AcceptEntry] = {}
        units: dict[str, Unit] = {}
        outcomes: dict[str, Outcome] = {}
        retracted = set(index.retracted)
        if index.nodes.keys() != graph.nodes.keys():
            raise VerificationFailed("the bundle does not cover exactly the tasks of the computation")
        for node_id in graph.order:
            node, number = graph.nodes[node_id], index.nodes[node_id]
            if number in retracted:
                raise VerificationFailed(f"the result of task {node_id} was retracted by the hub")
            receipt = entries.get(number)
            if not isinstance(receipt, AcceptEntry):
                raise VerificationFailed(f"there is no receipt for task {node_id}")
            try:
                needed = resolve(node, graph.manifest.runtime, outcomes)
            except MissingOutput as exc:
                raise VerificationFailed(f"task {node_id}: {exc}") from exc
            if not satisfies(needed, receipt.unit, receipt.outcome):
                raise VerificationFailed(f"the receipt for task {node_id} is for different work")
            if receipt.policy != node.policy:
                raise VerificationFailed(f"task {node_id} was not verified the way the scientist asked for")
            if receipt.outcome.status != "ok":
                raise VerificationFailed(f"task {node_id} did not succeed")
            if isinstance(node.policy, CertificatePolicy) and receipt.outcome != receipt.outcome.certified(
                node.policy.outputs
            ):
                raise VerificationFailed(f"the receipt for task {node_id} claims more than its checker can certify")
            receipts[node_id], units[node_id], outcomes[node_id] = receipt, receipt.unit, receipt.outcome
        return receipts, units, outcomes

    @staticmethod
    def _signatures(index: BundleIndex, node: str, receipt: AcceptEntry, leaves: _Leaves, number: int) -> Level:
        expected = (index.hub, receipt.unit.key, policy_digest(receipt.policy), receipt.outcome.digest)
        signers = set()
        for vote in receipt.votes:
            said = vote.attestation
            if (said.hub, said.unit, said.policy, said.outcome) != expected:
                raise VerificationFailed(f"a vote on task {node} is about something else")
            _check_vote(vote, node, leaves, number)
            if said.worker == index.hub or said.worker in signers:
                raise VerificationFailed(f"the votes on task {node} are not from distinct volunteers")
            signers.add(said.worker)
        for vote in receipt.dissent:
            _check_vote(vote, node, leaves, number)
        required = receipt.policy.quorum if isinstance(receipt.policy, QuorumPolicy) else 1
        return "signed" if len(signers) >= required else "hub_only"

    def _recheck_certificates(self, graph: Plan, units: dict[str, Unit], receipts: dict[str, AcceptEntry]) -> None:
        nodes = [node for node in graph.order if isinstance(graph.nodes[node].policy, CertificatePolicy)]
        for count, node in enumerate(nodes, 1):
            self._progress(f"re-running checker {count} of {len(nodes)} ({node})")
            policy = receipts[node].policy
            assert isinstance(policy, CertificatePolicy)
            check = checker_unit(units[node], policy, receipts[node].outcome, secrets.token_hex(32))
            verdict = self._run(node, check)
            if verdict is None:
                self._report.levels[node] = "unchecked"
            elif verdict.status != "ok":
                raise VerificationFailed(f"the checker rejects the result of task {node}")
            else:
                self._report.levels[node] = "rechecked"

    def _replay_units(self, graph: Plan, units: dict[str, Unit], outcomes: dict[str, Outcome]) -> None:
        levels = self._report.levels
        candidates = [node for node in graph.order if isinstance(graph.nodes[node].policy, QuorumPolicy)]
        # Results nobody else signed for are always recomputed. Of the rest, a random sample chosen here: whoever made the
        # bundle cannot know which.
        chosen = [node for node in candidates if levels[node] == "hub_only"]
        others = random.SystemRandom().sample(
            [node for node in candidates if levels[node] != "hub_only"], len(candidates) - len(chosen)
        )
        if self._replay == "all":
            chosen += others
        elif self._replay == "auto":
            budget = AUTO_REPLAY_FUEL - sum(outcomes[node].fuel for node in chosen)
            for node in others:
                if outcomes[node].fuel <= budget:
                    budget -= outcomes[node].fuel
                    chosen.append(node)
        else:
            chosen += others[: self._replay]
        for count, node in enumerate(chosen, 1):
            self._progress(f"re-executing task {count} of {len(chosen)} ({node})")
            found = self._run(node, units[node])
            if found is not None and found != outcomes[node]:
                found = self._run(node, units[node])  # rule out a hiccup of this computer before accusing anybody
            if found is None:
                levels[node] = "unchecked"
            elif found != outcomes[node]:
                raise VerificationFailed(f"re-executing task {node} gives a different result")
            else:
                levels[node] = "recomputed"

    def _run(self, node: str, unit: Unit) -> Outcome | None:
        """Execute here. None means this computer could not, which is no evidence either way."""
        try:
            result = execute_unit(unit, self._store, wall_seconds=self._wall_seconds, cache=self._cache)
        except (HostError, BlobError) as exc:
            self._report.problems.append(f"task {node} could not be run here: {exc}")
            return None
        return result.execution.outcome

    def _look_online(self, client: HubClient, checkpoint: Checkpoint, index: BundleIndex) -> None:
        self._progress("asking the hub for later retractions")
        if client.hub != index.hub:
            raise VerificationFailed(f"{client.url} is a different hub than the one in the bundle")
        current = Checkpoint.verify(client.get("/v1/log/checkpoint").decode("utf-8", "replace"), index.hub)
        proof = client.proof(f"/v1/log/consistency/{checkpoint.size}/{current.size}") if current.size else []
        if not merkle.verify_consistency(checkpoint.size, current.size, checkpoint.root, current.root, proof):
            raise VerificationFailed("the hub's current log does not contain the log in this bundle")
        retracted = client.get_json(f"/v1/log/retracted/{current.size}")["retracted"]
        if retracted_digest(retracted) != current.retracted:
            raise VerificationFailed("the hub's list of retractions does not match its signed checkpoint")
        for node, number in index.nodes.items():
            if number in retracted:
                raise VerificationFailed(f"the hub has since retracted the result of task {node}")
        self._report.online, self._report.log_size = True, current.size


def _check_vote(vote: Vote, node: str, leaves: _Leaves, number: int) -> None:
    if not vote.is_valid():
        raise VerificationFailed(f"a signature on task {node} is not valid")
    seen = vote.attestation.log
    if seen.size > number or leaves.view(seen.size) != seen:
        raise VerificationFailed(
            f"a volunteer who worked on task {node} was shown a different log. The hub is showing different histories to "
            "different people"
        )


def verify_bundle(path: Path, **options: object) -> Report:
    """Check the bundle at ``path``. Options as for :class:`Verifier`."""
    try:
        bundle = Bundle(path)
    except BundleError as exc:
        return Report("failed", problems=[str(exc)])
    try:
        with tempfile.TemporaryDirectory(prefix="csci-verify-") as scratch:
            return Verifier(bundle, Path(scratch), **options).run()  # type: ignore[arg-type]
    finally:
        bundle.close()


__all__ = ["LEVELS", "FinalOutput", "Report", "VerificationFailed", "Verifier", "verify_bundle"]
