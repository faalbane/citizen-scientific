"""Every report that these tests produce is held against what really happened, sentence by sentence."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from csci.blobs import BlobStore
from csci.evidence import AcceptEntry
from csci.model import CHALLENGE_ENV, CertificatePolicy, Outcome, QuorumPolicy, Unit
from csci.runtime.sandbox import SandboxResult
from csci.verify import Report, verify_bundle
from tests.evidence.forge import HUB, Parts, execute_here

Execute = Callable[..., SandboxResult]


class Facts:
    """What is true about one verification, established without asking the verifier."""

    def __init__(
        self, parts: Parts, attempts: list[tuple[Unit, Outcome | None]], *, hub_key: object, online: object
    ) -> None:
        self.hub, self.hub_key, self.online = parts.index["hub"], hub_key, online
        self.log_size, self.predating = len(parts.leaves) // 32, 0
        self.tasks: set[str] = set()
        self.reproduced: set[str] = set()  # an execution in this process gave the recorded outcome
        self.accepted: set[str] = set()  # the task's checker accepted the recorded outcome in this process, every time
        self.attempted: set[str] = set()  # one of the two was tried
        self.backed: set[str] = set()  # by as many volunteers as the policy asks for
        self.disputed: set[str] = set()
        for name, index in parts.index["nodes"].items():
            receipt = AcceptEntry.from_wire(parts.entries[index])
            self.tasks.add(name)
            self.predating += index < parts.index["run"]
            signers = {vote.attestation.worker for vote in receipt.votes}
            if len(signers) >= (receipt.policy.quorum if isinstance(receipt.policy, QuorumPolicy) else 1):
                self.backed.add(name)
            if any(vote.attestation.outcome != receipt.outcome.digest for vote in receipt.dissent):
                self.disputed.add(name)
            verdicts = [self._note_attempt(name, receipt, unit, outcome) for unit, outcome in attempts]
            if set(verdicts) - {None} == {True}:
                self.accepted.add(name)
        self.confirmed = self.reproduced | self.accepted
        self.signed = self.backed - self.attempted
        self.hub_only = self.tasks - self.backed - self.attempted
        self.undecided = self.attempted - self.confirmed

    def _note_attempt(self, name: str, receipt: AcceptEntry, unit: Unit, outcome: Outcome | None) -> bool | None:
        """Whether this was the task's checker, and what it said."""
        policy = receipt.policy
        if unit.core_key == receipt.unit.core_key:
            self.attempted.add(name)
            if outcome is not None and isinstance(policy, CertificatePolicy):
                outcome = outcome.certified(policy.outputs)
            if outcome == receipt.outcome:
                self.reproduced.add(name)
        if isinstance(policy, CertificatePolicy) and unit.kernel == policy.checker.kernel:
            claims = {f"claim/{output}": digest for output, digest in receipt.outcome.outputs.items()}
            if unit.files == {**receipt.unit.files, **claims} and len(unit.env[CHALLENGE_ENV]) == 64:
                self.attempted.add(name)
                return outcome is not None and outcome.status == "ok"
        return None


def _is_settled(facts: Facts) -> bool:
    return facts.hub_key == facts.hub and facts.confirmed | facts.signed == facts.tasks


# Everything a report may say, and when that is true. A sentence that is not listed here fails the test.
SENTENCES: list[tuple[str, Callable[..., bool]]] = [
    (r"PROVEN HERE\.", lambda f: f.confirmed == f.tasks),
    (r"CONSISTENT, PARTLY ON TRUST\.", lambda f: f.confirmed != f.tasks and _is_settled(f)),
    (r"NOT ESTABLISHED\.", lambda f: f.confirmed != f.tasks and not _is_settled(f)),
    (
        r"This computer re-executed (\d+) of (\d+) tasks? and got exactly the recorded results\.",
        lambda f, n, of: (n, of) == (len(f.reproduced), len(f.tasks)) and n > 0,
    ),
    (
        r"(?:This computer|It) re-ran the checkers of (\d+) of (\d+) tasks?, and they accepted the results\.",
        lambda f, n, of: (n, of) == (len(f.accepted - f.reproduced), len(f.tasks)) and n > 0,
    ),
    (r"This computer has not confirmed any result itself\.", lambda f: not f.confirmed),
    (r"This does not depend on the hub or the volunteers being honest\.", lambda f: f.confirmed == f.tasks),
    (
        r"It does depend on this computer, on the csci runtime, and on the kernels computing what the title claims, which "
        r"csci cannot judge\.",
        lambda f: True,
    ),
    (
        r"A checker shows that a result is valid, not that the task's own kernel produced it or that there is no better "
        r"one\.",
        lambda f: bool(f.accepted - f.reproduced),
    ),
    (
        r"Not re-executed, and resting on volunteers' signatures: (\d+) results?\. Each is right if at least one of its "
        r"signers was honest and had a working computer, but nobody can tell from here who holds the signing keys\.",
        lambda f, n: n == len(f.signed) > 0,
    ),
    (
        r"Disputed: (\d+) results? of these\. A volunteer signed something else, and the hub overruled that\.",
        lambda f, n: n == len(f.disputed & (f.signed | f.hub_only)) > 0,
    ),
    (r"Resting on the word of the hub alone: (\d+) results?\.", lambda f, n: n == len(f.hub_only) > 0),
    (
        r"Not checked, because this computer could not do it: (\d+) results?\.",
        lambda f, n: n == len(f.undecided) > 0,
    ),
    (
        r"The hub's key [0-9a-f]{12} comes from the bundle itself, and anybody can make a hub and volunteers\. Get the "
        r"key from the project and pass --hub-key\.",
        lambda f: f.hub_key is None,
    ),
    (r"To depend on nobody, re-execute everything with --replay all\.", lambda f: bool(f.signed | f.hub_only)),
    (r"Covers the first (\d+) entr(?:y|ies) of the hub's log\.", lambda f, n: n == f.log_size),
    (r"Use --online to look for later retractions\.", lambda f: f.online is None),
    (
        r"The hub's log has (\d+) entries now, and retracts none of these results\.",
        lambda f, n: f.online is not None and n >= f.log_size,
    ),
    (
        r"(\d+) results? (?:was|were) already in the hub's log before this computation was submitted\.",
        lambda f, n: n == f.predating > 0,
    ),
]


def check_every_word(text: str, facts: Facts) -> None:
    while text := text.strip():
        for pattern, is_true in SENTENCES:
            if found := re.match(pattern, text):
                assert is_true(facts, *map(int, found.groups())), f"not true here: {found[0]}"
                text = text[found.end() :]
                break
        else:
            pytest.fail(f"nobody vouches for this sentence: {text}")


class Bench:
    """Verifies bundles in this process, keeping track of what is executed."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.execute: Execute = execute_here
        self.attempts: list[tuple[Unit, Outcome | None]] = []

    def _record(self, unit: Unit, blobs: BlobStore, **options: Any) -> SandboxResult:
        self.attempts.append((unit, None))
        result = self.execute(unit, blobs, **options)
        self.attempts[-1] = (unit, result.execution.outcome)
        return result

    def verify(self, bundle: Parts | Path, **options: object) -> Report:
        """Verify as somebody who knows the hub's key, unless told otherwise."""
        options = {"hub_key": HUB.id, **options}
        path = bundle if isinstance(bundle, Path) else bundle.write(self.directory / "bundle.zip")
        self.attempts.clear()
        report = verify_bundle(path, **options)
        summary = report.summary()
        shown = [summary.replace("\n", ""), report.title, *report.problems]
        assert all(text.isprintable() for text in shown), "nothing a stranger wrote may control the terminal"
        assert report.exit_code == {"proven": 0, "consistent": 0, "unproven": 2, "failed": 1}[report.verdict]
        if report.verdict == "failed":
            assert summary == f"FAILED: {report.problems[0]}"
        else:
            assert isinstance(bundle, Parts), "a file whose content is unknown must not pass"
            check_every_word(summary, Facts(bundle, self.attempts, **{"online": None, **_relevant(options)}))
            assert not report.count("unchecked") or report.problems, "it has to say why"
        return report


def _relevant(options: Mapping[str, object]) -> dict[str, Any]:
    return {name: value for name, value in options.items() if name in ("hub_key", "online")}


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    bench = Bench(tmp_path)
    monkeypatch.setattr("csci.verify.execute_unit", bench._record)
    return bench
