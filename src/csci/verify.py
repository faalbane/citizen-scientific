"""Check a finished computation without trusting the volunteers or the hub.

What a check can establish depends on what *this* computer did, so every task ends up at one of these levels:

* ``recomputed``: re-executed here, with exactly the recorded outcome;
* ``rechecked``: its certificate checker was run here again and accepted. The result is valid. Whether the task's own kernel
  produced it was not looked at;
* ``signed``: enough distinct keys signed the outcome. Correct if at least one belongs to an honest volunteer with a
  working computer, but a hub can create keys for free, so this rests on trust;
* ``hub_only``: only the hub vouches for it;
* ``unchecked``: this computer could not run it.

The first two depend on nobody but the reader's own machine, the runtime, and the kernels doing what they are said to do.
That last point is outside csci's reach: it shows that a program was run faithfully, not that it was the right program.

This computer can make mistakes as well. Before anybody is accused, it has to get the same contradicting result twice and to
pass its self-test. If it cannot do that, it has established nothing.
"""

from __future__ import annotations

import random
import secrets
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from csci import merkle
from csci.blobs import BlobError, BlobStore
from csci.bundle import Bundle, BundleError, BundleIndex, Retractions, needed_blobs
from csci.canonical import CanonicalError
from csci.checkpoint import Checkpoint, CheckpointError, retracted_digest
from csci.client import HubClient, printable
from csci.dag import GraphError, MissingOutput, Plan, checker_unit, plan, resolve, satisfies
from csci.evidence import AcceptEntry, LogView, RunEntry, leaf_data, parse_log_entry
from csci.identity import short_id
from csci.local import execute_unit
from csci.model import CertificatePolicy, Manifest, Outcome, QuorumPolicy, Unit, policy_digest
from csci.runtime import selftest
from csci.runtime.errors import HostError
from csci.runtime.sandbox import CompileCache
from csci.worker.witness import continues, current_checkpoint

Level = Literal["recomputed", "rechecked", "signed", "hub_only", "unchecked"]
LEVELS: Final[tuple[Level, ...]] = ("recomputed", "rechecked", "signed", "hub_only", "unchecked")
INDEPENDENT: Final[frozenset[Level]] = frozenset({"recomputed", "rechecked"})

# How much to re-execute when the user does not say: about a minute on one core of a laptop. Starting a sandbox counts as well.
AUTO_REPLAY_FUEL: Final = 5 * 10**10
SANDBOX_FUEL: Final = 25 * 10**7

# In which order to re-execute tasks, from what is known before.
_DOUBT: Final[dict[Level, int]] = {"hub_only": 0, "unchecked": 0, "signed": 1, "rechecked": 2, "recomputed": 3}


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
    submitter: str = ""  # the key that signed the submission. Whose it is has to be learned elsewhere
    hub: str = ""
    hub_confirmed: bool = False
    log_size: int = 0
    levels: dict[str, Level] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)  # safe to print, although strangers have a say in the wording
    results: list[FinalOutput] = field(default_factory=list)
    predating: int = 0
    disputed: int = 0  # results of others that rest on trust although a volunteer returned something else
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
        head = {
            "proven": "PROVEN HERE.",
            "consistent": "CONSISTENT, PARTLY ON TRUST.",
            "unproven": "NOT ESTABLISHED.",
        }[self.verdict]
        lines = [f"{head} {self._deeds()}"]
        if self.verdict == "proven":
            lines.append(
                "This does not depend on the hub or the volunteers being honest. It does depend on this computer, on the csci "
                "runtime, and on the kernels computing what the title claims, which csci cannot judge."
            )
        if self.count("rechecked"):
            lines.append(
                "A checker shows that a result is valid, not that the task's own kernel produced it or that there is no "
                "better one."
            )
        lines += self._matters_of_trust()
        entries = _plural(self.log_size, "entry", "entries")
        if self.online:
            lines.append(f"The hub's log has {entries} now, and retracts none of these results.")
        else:
            lines.append(f"Covers the first {entries} of the hub's log. Use --online to look for later retractions.")
        if self.predating:
            older = _plural(self.predating, "result was", "results were")
            lines.append(f"{older} already in the hub's log before this computation was submitted.")
        return "\n".join(lines)

    def _deeds(self) -> str:
        """What this computer did."""
        tasks = _plural(len(self.levels), "task")
        deeds = []
        if recomputed := self.count("recomputed"):
            deeds.append(f"re-executed {recomputed} of {tasks} and got exactly the recorded results.")
        if rechecked := self.count("rechecked"):
            deeds.append(f"re-ran the checkers of {rechecked} of {tasks}, and they accepted the results.")
        return "This computer " + (" It ".join(deeds) or "has not confirmed any result itself.")

    def _matters_of_trust(self) -> list[str]:
        """What remains to be believed, and how to change that."""
        lines = []
        if signed := self.count("signed"):
            lines.append(
                f"Not re-executed, and resting on volunteers' signatures: {_plural(signed, 'result')}. Each is right if at "
                "least one of its signers was honest and had a working computer, but nobody can tell from here who holds the "
                "signing keys."
            )
        if hub_only := self.count("hub_only"):
            lines.append(f"Resting on the word of the hub alone: {_plural(hub_only, 'result')}.")
        if self.disputed:
            lines.append(
                f"Disputed: {_plural(self.disputed, 'result')} of these. A volunteer signed something else, and the hub "
                "overruled that."
            )
        if unchecked := self.count("unchecked"):
            lines.append(f"Not checked, because this computer could not do it: {_plural(unchecked, 'result')}.")
        if self.verdict != "proven" and not self.hub_confirmed:
            lines.append(
                f"The hub's key {short_id(self.hub)} comes from the bundle itself, and anybody can make a hub and "
                "volunteers. Get the key from the project and pass --hub-key."
            )
        if signed or hub_only:
            lines.append("To depend on nobody, re-execute everything with --replay all.")
        return lines


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


class _Leaves:
    """Merkle roots of any prefix of the log, from its leaf hashes."""

    def __init__(self, data: bytes, size: int) -> None:
        if len(data) != size * merkle.HASH_SIZE:
            raise VerificationFailed("the log hashes do not match the signed checkpoint")
        self.size = size
        self._levels = [data]
        while len(self._levels[-1]) > merkle.HASH_SIZE:
            self._levels.append(merkle.parents(self._levels[-1]))

    def leaf(self, index: int) -> bytes:
        return self._read(0, index)

    def _read(self, level: int, index: int) -> bytes:
        return self._levels[level][index * merkle.HASH_SIZE : (index + 1) * merkle.HASH_SIZE]

    def root(self, size: int) -> bytes:
        return merkle.root_hash(size, self._read)

    def show(self, view: LogView) -> bool:
        """Whether this log looked like ``view`` when it had that size."""
        return view.size <= self.size and view.root == "sha256:" + self.root(view.size).hex()


class Verifier:
    """Performs the checks in order, cheap ones first. The first contradiction ends it.

    ``replay`` says how many tasks to re-execute: a number, ``"all"``, or ``"auto"`` for what fits into about a minute.
    Results that only the hub vouches for or that a volunteer disputed come first, and ``"auto"`` takes all of those. The
    others follow in random order. Certificate checkers are always run, so the tasks they accepted come last.
    """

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
        self._disputed: set[str] = set()

    def run(self) -> Report:
        try:
            self._verify()
        except (VerificationFailed, BundleError, CheckpointError, CanonicalError, GraphError, BlobError) as exc:
            self._fail(str(exc))
        return self._report

    def _fail(self, problem: str) -> None:
        self._report.verdict = "failed"
        self._report.problems.insert(0, printable(problem))

    def _verify(self) -> None:
        report, bundle = self._report, self._bundle
        # 1. Whose log this is about.
        index = bundle.parse("bundle.json", BundleIndex.from_wire)
        report.hub, report.hub_confirmed = index.hub, self._hub_key == index.hub
        if self._hub_key is not None and not report.hub_confirmed:
            raise VerificationFailed(f"this bundle is from hub {index.hub}, not from {self._hub_key}")

        # 2. The hub's signature on the log, and the log hashes behind it.
        note = bundle.read("checkpoint")
        checkpoint = Checkpoint.verify(note, index.hub)
        if checkpoint.origin != index.hub:
            raise VerificationFailed("the checkpoint belongs to another log")
        if not Checkpoint.has_only_the_hubs_signature(note):
            raise VerificationFailed("the checkpoint carries another signature, which nobody has checked")
        leaves = _Leaves(bundle.read("leaves"), checkpoint.size)
        if leaves.root(leaves.size) != checkpoint.root:
            raise VerificationFailed("the log hashes do not match the signed checkpoint")
        report.log_size = checkpoint.size

        # 3. Retractions. The hub signed a list of them. One that it kept off that list cannot be noticed here, only by
        # somebody who reads the whole log.
        if retracted_digest(index.retracted) != checkpoint.retracted:
            raise VerificationFailed("the list of retractions does not match the signed checkpoint")
        if index.retracted != sorted(set(index.retracted)):
            raise VerificationFailed("the list of retractions is not in order")
        if not all(0 <= number < checkpoint.size for number in index.retracted):
            raise VerificationFailed("the hub retracted something that is not in its log")

        # 4. Every entry we rely on is really in the log.
        entries = {}
        for number in bundle.entry_indexes:
            entry = bundle.parse(f"entries/{number}.json", parse_log_entry)
            if number >= leaves.size or merkle.leaf_hash(leaf_data(entry)) != leaves.leaf(number):
                raise VerificationFailed(f"entry {number} is not in the signed log")
            entries[number] = entry

        # 5. The computation is the one the scientist submitted: nothing renamed, nothing left out.
        manifest = bundle.parse("manifest.json", Manifest.from_wire)
        submitted = entries.get(index.run)
        if not isinstance(submitted, RunEntry) or submitted.submission.hub != index.hub or not submitted.is_valid():
            raise VerificationFailed("there is no valid submission for this computation in the log")
        if submitted.submission.manifest != manifest.digest:
            raise VerificationFailed("the computation described here is not the one that was submitted")
        report.title, report.submitter = manifest.title, submitted.submitter
        graph = plan(manifest)

        # 6. Walk the graph. Each task is derived again from its checked predecessors.
        receipts = self._derive(graph, index, entries)
        report.predating = sum(1 for node in graph.order if index.nodes[node] < index.run)

        # 7. Who vouches for each result.
        for node in graph.order:
            report.levels[node] = self._signatures(index, node, receipts[node], leaves)

        # 8. The files. Exactly the ones that belong here, and each what its name says.
        bundle.check_complete({index.run, *index.nodes.values()}, needed_blobs(graph, receipts))
        bundle.unpack_blobs(self._store)

        # 9. Anything newer. Before the part that may take hours, in case nobody answers.
        if self._online is not None:
            self._look_online(self._online, checkpoint, index)

        # 10. See for ourselves.
        self._recheck_certificates(receipts)
        self._replay_units(receipts)

        for node in graph.sinks:
            for name, digest in sorted(receipts[node].outcome.outputs.items()):
                report.results.append(FinalOutput(node, name, digest, self._store.size(digest)))
        report.disputed = sum(1 for node in self._disputed if report.levels[node] in ("signed", "hub_only"))
        if set(report.levels.values()) <= INDEPENDENT:
            report.verdict = "proven"
        elif report.count("hub_only", "unchecked") or not report.hub_confirmed:
            report.verdict = "unproven"
        else:
            report.verdict = "consistent"

    # --- on paper --------------------------------------------------------------------------------------

    @staticmethod
    def _derive(graph: Plan, index: BundleIndex, entries: Mapping[int, object]) -> dict[str, AcceptEntry]:
        """The receipt for every task, in topological order, each for exactly the work the graph asks for."""
        receipts: dict[str, AcceptEntry] = {}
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
            receipts[node_id], outcomes[node_id] = receipt, receipt.outcome
        return receipts

    def _signatures(self, index: BundleIndex, node: str, receipt: AcceptEntry, leaves: _Leaves) -> Level:
        """Check every vote on one task, for and against the result."""
        about = (index.hub, receipt.unit.key, policy_digest(receipt.policy))
        seen = {index.hub}  # the hub cannot be its own volunteer
        for vote in [*receipt.votes, *receipt.dissent]:
            said = vote.attestation
            if (said.hub, said.unit, said.policy) != about:
                raise VerificationFailed(f"a vote on task {node} is about something else")
            if not vote.is_valid():
                raise VerificationFailed(f"a signature on task {node} is not valid")
            if said.worker in seen:
                raise VerificationFailed(f"the votes on task {node} are not from distinct volunteers")
            seen.add(said.worker)
            # This includes votes from the future: the root of a log that contains a vote depends on what the vote says.
            if not leaves.show(said.log):
                raise VerificationFailed(
                    f"a volunteer who worked on task {node} signed for a different log. The hub showed different histories to "
                    "different people, or recorded a vote that it had to refuse"
                )
        if any(vote.attestation.outcome != receipt.outcome.digest for vote in receipt.votes):
            raise VerificationFailed(f"a vote on task {node} is for a different result")
        if any(vote.attestation.outcome == receipt.outcome.digest for vote in receipt.dissent):
            raise VerificationFailed(f"a vote on task {node} is listed as one against the result it is for")
        if receipt.dissent:
            self._disputed.add(node)
        required = receipt.policy.quorum if isinstance(receipt.policy, QuorumPolicy) else 1
        return "signed" if len(receipt.votes) >= required else "hub_only"

    def _look_online(self, client: HubClient, checkpoint: Checkpoint, index: BundleIndex) -> None:
        """Compare with what the hub says today. If it does not answer, that is an exception and no verdict."""
        self._progress("asking the hub for later retractions")
        if client.hub != index.hub:
            raise VerificationFailed(f"{client.url} is a different hub than the one in the bundle")
        _, current = current_checkpoint(client)
        if not continues(client, checkpoint, current):
            raise VerificationFailed("the hub's current log does not contain the log in this bundle")
        try:
            retracted = Retractions.from_wire(client.get_json(f"/v1/log/retracted/{current.size}")).retracted
        except (ValidationError, CanonicalError):
            retracted = None
        if retracted is None or retracted_digest(retracted) != current.retracted:
            raise VerificationFailed("the hub's list of retractions does not match its signed checkpoint")
        gone = set(retracted)
        for node, number in index.nodes.items():
            if number in gone:
                raise VerificationFailed(f"the hub has since retracted the result of task {node}")
        self._report.online, self._report.log_size = True, current.size

    # --- in practice -----------------------------------------------------------------------------------

    def _recheck_certificates(self, receipts: Mapping[str, AcceptEntry]) -> None:
        certified = {node: r for node, r in receipts.items() if isinstance(r.policy, CertificatePolicy)}
        for count, (node, receipt) in enumerate(certified.items(), 1):
            self._progress(f"re-running checker {count} of {len(certified)} ({node})")
            assert isinstance(receipt.policy, CertificatePolicy)
            check = checker_unit(receipt.unit, receipt.policy, receipt.outcome, secrets.token_hex(32))
            verdict = self._run(node, check)
            if verdict is not None and verdict.status != "ok":
                verdict = self._insist(node, verdict, partial(self._run, node, check))
            if verdict is None:
                self._report.levels[node] = "unchecked"
            elif verdict.status != "ok":
                raise VerificationFailed(f"the checker rejects the result of task {node}")
            else:
                self._report.levels[node] = "rechecked"

    def _replay_units(self, receipts: Mapping[str, AcceptEntry]) -> None:
        levels, chosen = self._report.levels, self._choose(receipts)
        for count, node in enumerate(chosen, 1):
            self._progress(f"re-executing task {count} of {len(chosen)} ({node})")
            recorded, execute = receipts[node].outcome, partial(self._execute, node, receipts[node])
            found = execute()
            if found is not None and found != recorded:
                found = self._insist(node, found, execute, recorded)
            if found == recorded:
                levels[node] = "recomputed"
            elif found is not None:
                raise VerificationFailed(f"re-executing task {node} gives a different result")
            elif levels[node] != "rechecked":
                levels[node] = "unchecked"

    def _choose(self, receipts: Mapping[str, AcceptEntry]) -> list[str]:
        """Which tasks to re-execute, the most doubtful first."""
        if self._replay == "all":
            return list(receipts)
        doubt = {node: _DOUBT[level] for node, level in self._report.levels.items()} | dict.fromkeys(self._disputed, 0)
        # Within a class, the order is chosen here and now: whoever made the bundle cannot know what will be looked at.
        tasks = random.SystemRandom().sample(list(receipts), len(receipts))
        tasks.sort(key=doubt.__getitem__)
        if self._replay != "auto":
            return tasks[: self._replay]
        chosen, budget = [], AUTO_REPLAY_FUEL
        for node in tasks:
            if isinstance(receipts[node].policy, CertificatePolicy):
                continue  # its checker has run, and nobody knows how long the task itself takes
            cost = receipts[node].outcome.fuel + SANDBOX_FUEL
            if doubt[node] == 0 or cost <= budget:
                chosen.append(node)
                budget -= cost
        return chosen

    def _execute(self, node: str, receipt: AcceptEntry) -> Outcome | None:
        """What this computer gets for a task, in the form in which its policy reports results."""
        unit = receipt.unit
        if isinstance(receipt.policy, CertificatePolicy):
            outcome = self._run(node, unit)
            return None if outcome is None else outcome.certified(receipt.policy.outputs)
        # A true record states exactly how much fuel the task takes. Allow no more than that, so that nobody can make this
        # computer work for hours by calling a long task short.
        fuel = min(unit.limits.fuel, receipt.outcome.fuel + 1)
        limits = unit.limits.model_copy(update={"fuel": fuel})
        return self._run(node, unit.model_copy(update={"limits": limits}))

    def _insist(
        self, node: str, first: Outcome, execute: Callable[[], Outcome | None], recorded: Outcome | None = None
    ) -> Outcome | None:
        """An outcome that contradicts the record, confirmed. None if it is this computer that cannot be relied on."""
        second = execute()
        if second is None:
            return None
        if second != first:
            self._note(f"this computer got two different results for task {node}; check it with `csci doctor`")
            return second if second == recorded else None  # nobody hits the recorded result by accident
        if not self._is_healthy():
            self._note(
                f"this computer disagrees about task {node}, but fails its self-test; check it with `csci doctor`"
            )
            return None
        return second

    def _is_healthy(self) -> bool:
        """Whether this computer computes what every other computer computes."""
        unit, wasm, files = selftest.probe()
        for data in (wasm, *files.values()):
            self._store.put(data)
        outcome = self._run("self-test", unit)
        return outcome is not None and outcome.digest == selftest.GOLDEN_PROBE_OUTCOME

    def _run(self, node: str, unit: Unit) -> Outcome | None:
        """Execute here. None means this computer could not, which is no evidence either way."""
        try:
            result = execute_unit(unit, self._store, wall_seconds=self._wall_seconds, cache=self._cache)
        except (HostError, BlobError, OSError) as exc:
            reason = (str(exc).strip() or type(exc).__name__).splitlines()[-1]  # of a traceback, the line that matters
            self._note(f"task {node} could not be run here: {reason}")
            return None
        return result.execution.outcome

    def _note(self, problem: str) -> None:
        self._report.problems.append(printable(problem))


def verify_bundle(path: Path, **options: object) -> Report:
    """Check the bundle at ``path``. Options as for :class:`Verifier`.

    Trouble that says nothing about the bundle is raised: an OSError if this computer cannot read or unpack it, and the
    exceptions of :mod:`csci.client` if the hub was to be asked and did not answer.
    """
    try:
        bundle = Bundle(path)
    except BundleError as exc:
        return Report("failed", problems=[printable(str(exc))])
    try:
        with tempfile.TemporaryDirectory(prefix="csci-verify-") as scratch:
            return Verifier(bundle, Path(scratch), **options).run()  # type: ignore[arg-type]
    finally:
        bundle.close()


__all__ = ["LEVELS", "FinalOutput", "Report", "VerificationFailed", "Verifier", "verify_bundle"]
