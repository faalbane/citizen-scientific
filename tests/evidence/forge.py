"""A workshop for forgeries.

A dishonest hub can sign anything, invent as many volunteers as it likes, and write its log in any order. Everything here is
therefore built directly from the model classes, with every key at hand. :meth:`Forge.run` logs a complete computation, honest
unless told otherwise, and returns the :class:`Parts` of its bundle, any of which can be replaced before it is written: that is
what somebody without keys can do to a file.
"""

from __future__ import annotations

import base64
import json
import struct
import zipfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from csci import Graph, Limits, certificate, merkle, quorum
from csci.blobs import BlobStore
from csci.bundle import needed_blobs
from csci.canonical import canonical_json, digest_bytes, digest_hex, tagged_bytes
from csci.checkpoint import Checkpoint, retracted_digest
from csci.client import MAX_ANSWER_BYTES, HubClient, HubRefused
from csci.dag import plan, resolve
from csci.evidence import (
    AcceptEntry,
    Attestation,
    Claims,
    LogView,
    RetractEntry,
    RunEntry,
    Submission,
    Vote,
)
from csci.identity import Identity
from csci.merkle import MemoryTree
from csci.model import CertificatePolicy, Manifest, Model, Outcome, Policy, Unit, policy_digest
from csci.runtime import engine
from csci.runtime.sandbox import SandboxResult
from tests.conftest import shared_engine, wat

HUB, OTHER_HUB, SCIENTIST = (Identity.from_seed(name * 32) for name in (b"H", b"O", b"S"))
ALICE, BOB, CAROL, MALLORY = (Identity.from_seed(name * 32) for name in (b"a", b"b", b"c", b"m"))

SMALL = Limits(fuel=10**8, memory_bytes=2**21, output_bytes=2**17)

_FILES = """
  (import "wasi_snapshot_preview1" "path_open"
    (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
"""
_HELPERS = """
  ;; Reads up to $room bytes of the file into $to. Returns how many there were, or none if there is no such file.
  (func $load (param $path i32) (param $length i32) (param $to i32) (param $room i32) (result i32)
    (if (call $path_open (i32.const 3) (i32.const 0) (local.get $path) (local.get $length) (i32.const 0)
          (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 1036))
      (then (return (i32.const 0))))
    (i32.store (i32.const 1024) (local.get $to))
    (i32.store (i32.const 1028) (local.get $room))
    (drop (call $fd_read (i32.load (i32.const 1036)) (i32.const 1024) (i32.const 1) (i32.const 1032)))
    (i32.load (i32.const 1032)))
  (func $print (param $from i32) (param $length i32)
    (i32.store (i32.const 1024) (local.get $from))
    (i32.store (i32.const 1028) (local.get $length))
    (drop (call $fd_write (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 1032))))
"""

# Prints its arguments and then the files in/a and in/b, so that every task has an answer of its own and passes on what it
# was given.
TRACE = wat(f"""
(module {_FILES}
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
  (memory (export "memory") 2)
  (data (i32.const 1100) "in/ain/b")
  {_HELPERS}
  (func (export "_start")
    (drop (call $sizes (i32.const 1040) (i32.const 1044)))
    (drop (call $args (i32.const 2048) (i32.const 4096)))
    (call $print (i32.const 4096) (i32.load (i32.const 1044)))
    (call $print (i32.const 65536)
      (call $load (i32.const 1100) (i32.const 4) (i32.const 65536) (i32.const 65536)))
    (call $print (i32.const 65536)
      (call $load (i32.const 1104) (i32.const 4) (i32.const 65536) (i32.const 65536)))))
""")

# Prints the smallest factor of the number in in/n. Both are 32-bit little-endian.
FACTOR = wat(f"""
(module {_FILES}
  (memory (export "memory") 1)
  (data (i32.const 1100) "in/n")
  {_HELPERS}
  (func (export "_start") (local $f i32)
    (drop (call $load (i32.const 1100) (i32.const 4) (i32.const 1200) (i32.const 4)))
    (local.set $f (i32.const 2))
    (block $found (loop $next
      (br_if $found (i32.eqz (i32.rem_u (i32.load (i32.const 1200)) (local.get $f))))
      (local.set $f (i32.add (local.get $f) (i32.const 1)))
      (br $next)))
    (i32.store (i32.const 1204) (local.get $f))
    (call $print (i32.const 1204) (i32.const 4))))
""")

# Accepts any factor other than 1 and the number itself, not only the smallest.
DIVIDES = wat(f"""
(module {_FILES}
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 1100) "in/nclaim/stdout")
  {_HELPERS}
  (func (export "_start")
    (drop (call $load (i32.const 1100) (i32.const 4) (i32.const 1200) (i32.const 4)))
    (drop (call $load (i32.const 1104) (i32.const 12) (i32.const 1204) (i32.const 4)))
    (if (i32.le_u (i32.load (i32.const 1204)) (i32.const 1)) (then (call $exit (i32.const 1))))
    (if (i32.ge_u (i32.load (i32.const 1204)) (i32.load (i32.const 1200))) (then (call $exit (i32.const 1))))
    (if (i32.rem_u (i32.load (i32.const 1200)) (i32.load (i32.const 1204))) (then (call $exit (i32.const 1))))))
""")

# Recurses until the native stack ends, which happens at a different depth on every kind of computer.
BOTTOMLESS = wat("""
(module (memory (export "memory") 1)
  (func $down (param i64) (result i64) (i64.add (call $down (local.get 0)) (i64.const 1)))
  (func (export "_start") (drop (call $down (i64.const 0)))))
""")


def u32(number: int) -> bytes:
    return struct.pack("<I", number)


def execute_here(unit: Unit, blobs: BlobStore, **_: object) -> SandboxResult:
    """What :func:`csci.local.execute_unit` does, in this process: a hundred times faster and just as deterministic."""
    files = {path: blobs.get(digest) for path, digest in unit.files.items()}
    prepared = shared_engine(unit.limits.memory_bytes)
    execution = engine.execute(unit, blobs.get(unit.kernel), files, engine=prepared)
    for data in execution.outputs.values():
        blobs.put(data)
    return SandboxResult(execution, 0.0)


def chain(length: int = 3) -> Graph:
    """Tasks t0, t1, ... each of which reads what the one before it printed."""
    graph = Graph("chain", title="A chain of tasks")
    kernel = graph.kernel("trace", TRACE)
    last = graph.task("t0", kernel, args=[0], files={"in/b": b"a file"}, limits=SMALL)
    for index in range(1, length):
        last = graph.task(f"t{index}", kernel, args=[index], files={"in/a": last.stdout}, limits=SMALL)
    return graph


def factoring(number: int = 91) -> Graph:
    """One certified task, and one confirmed by a quorum that builds on it."""
    graph = Graph("factoring", title="A factor")
    factor, divides, trace = (graph.kernel(*k) for k in (("factor", FACTOR), ("divides", DIVIDES), ("trace", TRACE)))
    checked = certificate(divides, outputs=["stdout"], limits=SMALL)
    found = graph.task("factor", factor, files={"in/n": u32(number)}, limits=SMALL, verify=checked)
    graph.task("report", trace, files={"in/a": found.stdout}, limits=SMALL, verify=quorum(2))
    return graph


Members = list[tuple[str, bytes]]


@dataclass
class Parts:
    """What goes into a bundle, in the form it is written."""

    index: dict[str, Any]
    manifest: dict[str, Any]
    checkpoint: str
    leaves: bytes
    entries: dict[int, dict[str, Any]]
    blobs: dict[str, bytes]

    def members(self) -> Members:
        return [
            ("bundle.json", canonical_json(self.index)),
            ("manifest.json", canonical_json(self.manifest)),
            ("checkpoint", self.checkpoint.encode()),
            ("leaves", self.leaves),
            *((f"entries/{number}.json", canonical_json(entry)) for number, entry in self.entries.items()),
            *((f"blobs/{digest_hex(digest)}", data) for digest, data in self.blobs.items()),
        ]

    def write(self, path: Path) -> Path:
        return pack(path, self.members())

    @classmethod
    def read(cls, path: Path) -> Parts:
        """The parts of a bundle that somebody else made."""
        with zipfile.ZipFile(path) as archive:
            files = {name: archive.read(name) for name in archive.namelist()}
        return cls(
            index=json.loads(files.pop("bundle.json")),
            manifest=json.loads(files.pop("manifest.json")),
            checkpoint=files.pop("checkpoint").decode(),
            leaves=files.pop("leaves"),
            entries={int(name[8:-5]): json.loads(data) for name, data in files.items() if name.startswith("entries/")},
            blobs={"sha256:" + name[6:]: data for name, data in files.items() if name.startswith("blobs/")},
        )


def pack(path: Path, members: Iterable[tuple[str | zipfile.ZipInfo, bytes]]) -> Path:
    """Written by Python's own module, which has to give the very bytes that csci writes and expects."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)) if isinstance(name, str) else name
            if isinstance(name, str):
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system, info.external_attr = 3, 0o644 << 16
            archive.writestr(info, data)
    return path


class Forge:
    """A hub that signs whatever it is told to."""

    def __init__(self, hub: Identity = HUB) -> None:
        self.hub = hub
        self.tree = MemoryTree()
        self.log: list[dict[str, Any]] = []
        self.blobs: dict[str, bytes] = {}
        self.retracted: list[int] = []
        self._known: dict[tuple[str, str], int] = {}

    # --- the log ---------------------------------------------------------------------------------------

    def append(self, entry: Model | dict[str, Any]) -> int:
        """Add an entry, which need not be one that the models allow."""
        wire = entry.to_wire() if isinstance(entry, Model) else entry
        self.log.append(wire)
        return self.tree.append(tagged_bytes("receipt", wire))

    def view(self, size: int | None = None) -> LogView:
        size = self.tree.size if size is None else size
        return LogView(size=size, root="sha256:" + self.tree.root(size).hex())

    def leaves(self, size: int | None = None) -> bytes:
        return b"".join(self.tree.read(0, index) for index in range(self.tree.size if size is None else size))

    def checkpoint(self, size: int | None = None, /, **changes: Any) -> str:
        """The hub's signature on its log, or with ``changes`` on something else."""
        size = self.tree.size if size is None else size
        honest = Checkpoint(self.hub.id, size, self.tree.root(size), retracted_digest(self.retracted))
        return replace(honest, **changes).sign(self.hub)

    # --- entries ---------------------------------------------------------------------------------------

    def submit(self, manifest: Manifest, scientist: Identity = SCIENTIST) -> int:
        submission = Submission(hub=self.hub.id, manifest=manifest.digest)
        signature = scientist.sign_object("submission", submission.to_wire())
        return self.append(
            RunEntry(
                run=manifest.name, submission=submission, submitter=scientist.id, signature=signature, submitted_at=0
            )
        )

    def vote(self, who: Identity, unit: Unit, policy: Policy, outcome: Outcome, /, **changes: Any) -> Vote:
        """A valid signature of ``who`` under the truth, or with ``changes`` under anything else."""
        fields = {
            "hub": self.hub.id,
            "worker": who.id,
            "unit": unit.key,
            "policy": policy_digest(policy),
            "outcome": outcome.digest,
            "log": self.view(),
        }
        return Vote.sign(Attestation(**{**fields, **changes}), who)

    def accept(
        self, unit: Unit, policy: Policy, outcome: Outcome, votes: Sequence[Vote], dissent: Sequence[Vote] = ()
    ) -> int:
        claims = Claims(method="audit", audited=True, accepted_at=0)  # whatever else happened, say it was audited
        return self.append(
            AcceptEntry(
                unit=unit, policy=policy, outcome=outcome, votes=list(votes), dissent=list(dissent), claims=claims
            )
        )

    def retract(self, index: int, right: Outcome | None = None) -> int:
        self.retracted.append(index)
        return self.append(RetractEntry(index=index, outcome=right, reason="it was wrong", retracted_at=0))

    # --- whole computations ----------------------------------------------------------------------------

    def truth(self, unit: Unit, policy: Policy) -> Outcome:
        """What an honest volunteer returns."""
        files = {path: self.blobs[digest] for path, digest in unit.files.items()}
        prepared = shared_engine(unit.limits.memory_bytes)
        execution = engine.execute(unit, self.blobs[unit.kernel], files, engine=prepared)
        self.blobs |= {digest_bytes(data): data for data in execution.outputs.values()}
        outcome = execution.outcome
        return outcome.certified(policy.outputs) if isinstance(policy, CertificatePolicy) else outcome

    def silence(self, unit: Unit, policy: Policy) -> Outcome:
        """What a task gives that prints nothing. For kernels that nobody should have to run."""
        nothing = digest_bytes(b"")
        self.blobs[nothing] = b""
        outputs = {"stdout": nothing, "stderr": nothing}
        return Outcome(status="ok", reason="exit", exit_code=0, fuel=1, outputs=outputs)

    def lie(self, honest: Outcome, stdout: bytes) -> Outcome:
        """The same, except for what was printed."""
        self.blobs[digest_bytes(stdout)] = stdout
        return Outcome.from_wire({**honest.to_wire(), "outputs": {**honest.outputs, "stdout": digest_bytes(stdout)}})

    def run(
        self,
        graph: Graph | Manifest,
        *,
        voters: Sequence[Identity] = (ALICE, BOB),
        lies: Mapping[str, bytes] | None = None,
        compute: Callable[[Unit, Policy], Outcome] | None = None,
        accept: Callable[[Unit, Policy, Outcome], int] | None = None,
    ) -> Parts:
        """Log a submission and one receipt per task, signed by ``voters``, and pack the lot.

        ``lies`` replaces the standard output of some tasks. What comes after them is computed honestly from the lie. Results
        that are already in the log are used again. ``compute`` replaces :meth:`truth`, and ``accept`` writes receipts in
        some other way.
        """
        manifest = graph
        if isinstance(graph, Graph):
            manifest = graph.manifest()
            self.blobs |= graph.blobs
        assert isinstance(manifest, Manifest)
        run = self.submit(manifest)
        outcomes: dict[str, Outcome] = {}
        receipts: dict[str, int] = {}
        steps = plan(manifest)
        for name in steps.order:
            node = steps.nodes[name]
            unit = resolve(node, manifest.runtime, outcomes)
            outcomes[name] = (compute or self.truth)(unit, node.policy)
            if lies and name in lies:
                outcomes[name] = self.lie(outcomes[name], lies[name])
            known = (unit.key, policy_digest(node.policy))
            if known not in self._known or self._known[known] in self.retracted:
                if accept is not None:
                    self._known[known] = accept(unit, node.policy, outcomes[name])
                else:
                    votes = [self.vote(who, unit, node.policy, outcomes[name]) for who in voters]
                    self._known[known] = self.accept(unit, node.policy, outcomes[name], votes)
            receipts[name] = self._known[known]
        return self.parts(manifest, run, receipts)

    def parts(self, manifest: Manifest, run: int, receipts: Mapping[str, int]) -> Parts:
        """The bundle that a computation has at this point of the log."""
        accepted = {name: AcceptEntry.from_wire(self.log[index]) for name, index in receipts.items()}
        index = {
            "schema": "csci/bundle/v1",
            "hub": self.hub.id,
            "run": run,
            "nodes": dict(receipts),
            "retracted": sorted(self.retracted),
        }
        return Parts(
            index=index,
            manifest=manifest.to_wire(),
            checkpoint=self.checkpoint(),
            leaves=self.leaves(),
            entries={number: self.log[number] for number in sorted({run, *receipts.values()})},
            blobs={digest: self.blobs[digest] for digest in sorted(needed_blobs(plan(manifest), accepted))},
        )


class Served(HubClient):
    """What a hub answers, after the client has checked that it was the hub that answered.

    Everything it says about its log comes from a :class:`Forge`. ``answers`` replaces what it says at some address, by a
    value, by raw bytes, or by an exception.
    """

    def __init__(self, forge: Forge, answers: Mapping[str, object] | None = None) -> None:
        self.url, self._hub, self._forge = "https://hub.example", forge.hub.id, forge
        self.answers = dict(answers or {})

    def get(self, path: str, max_bytes: int = MAX_ANSWER_BYTES) -> bytes:
        for address, answer in self.answers.items():
            if path.startswith(address):
                if isinstance(answer, Exception):
                    raise answer
                return answer if isinstance(answer, bytes) else canonical_json(answer)
        what, *numbers = path.removeprefix("/v1/log/").split("/")
        forge, tree = self._forge, self._forge.tree
        if what == "checkpoint":
            return forge.checkpoint().encode()
        if what == "leaves":
            return forge.leaves(int(numbers[0]))
        if what == "retracted":
            return canonical_json({"retracted": sorted(forge.retracted)})
        if what == "entries":
            return canonical_json(forge.log[int(numbers[0])])
        assert what == "consistency", path
        try:
            proof = merkle.consistency_proof(int(numbers[0]), int(numbers[1]), tree.read)
        except (ValueError, KeyError) as exc:
            raise HubRefused(400, "no such proof") from exc
        return canonical_json({"proof": [base64.b64encode(item).decode() for item in proof]})

    def download(self, digest: str, store: BlobStore, max_bytes: int) -> None:
        store.put_stream([self._forge.blobs[digest]], digest, max_bytes)
