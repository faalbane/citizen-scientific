"""The data every part of csci agrees on.

These models *are* the protocol. They are strict (no coercion, no unknown fields) and immutable, and every digest
is computed over their canonical JSON form with all fields present.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Annotated, Any, Final, Literal, Self

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from csci.canonical import DIGEST_RE, canonical_json, digest_object, parse_json
from csci.identity import is_identity
from csci.runtime.abi import MAX_OUTPUT_FILES, MAX_OUTPUT_NAME
from csci.text import is_plain

MAX_ARGS: Final = 1024
MAX_ARG_CHARS: Final = 65_536
MAX_FILES: Final = 10_000
MAX_GUEST_PATH: Final = 1024
MAX_OUTPUTS: Final = MAX_OUTPUT_FILES + 2  # stdout and stderr
MAX_FUEL: Final = 10**15
MAX_MEMORY_BYTES: Final = 4 * 2**30  # all that a 32-bit address can name

_SEGMENT = r"[A-Za-z0-9._+@=-]{1,255}"
_PATH_RE: Final = re.compile(rf"\A{_SEGMENT}(/{_SEGMENT})*\Z")
_ENV_NAME_RE: Final = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")

# Writable or meaningful to the runtime, so never an input.
_RESERVED_ROOTS: Final = frozenset({"out", "tmp", "dev", "proc"})
CLAIM_ROOT: Final = "claim"


def _no_nul(value: str) -> str:
    if "\0" in value:
        raise ValueError("must not contain a NUL byte")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("must be valid Unicode without lone surrogates") from exc
    return value


def _guest_path(path: str) -> str:
    if len(path) > MAX_GUEST_PATH or not _PATH_RE.match(path):
        raise ValueError(f"invalid guest path {path[:80]!r}: use letters, digits and . _ + @ = - separated by '/'")
    if any(part in {".", ".."} for part in path.split("/")):
        raise ValueError(f"guest path {path!r} must not contain '.' or '..'")
    return path


def _input_path(path: str) -> str:
    _guest_path(path)
    if path.split("/", 1)[0] in _RESERVED_ROOTS:
        raise ValueError(f"input path {path!r} is reserved; put inputs under in/")
    return path


def _output_name(name: str) -> str:
    if name in {"stdout", "stderr"}:
        return name
    _guest_path(name)
    if not name.startswith("out/") or len(name) > MAX_OUTPUT_NAME:
        raise ValueError(
            f"output name {name[:80]!r} must be stdout, stderr or start with out/, and have at most {MAX_OUTPUT_NAME} characters"
        )
    return name


def _env_name(name: str) -> str:
    if not _ENV_NAME_RE.match(name):
        raise ValueError(f"invalid environment variable name {name[:80]!r}")
    return name


def _identity(value: str) -> str:
    if not is_identity(value):
        raise ValueError(f"not a usable ed25519 identity: {value[:80]!r}")
    return value


def check_no_path_conflicts(paths: Iterable[str]) -> None:
    """A guest path cannot be both a file and a directory."""
    known = set(paths)
    for path in known:
        parent = path
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            if parent in known:
                raise ValueError(f"{parent!r} is a file, so it cannot also contain {path!r}")


def at_most(count: int) -> BeforeValidator:
    """Refuse an object with too many members before looking at any of them.

    ``max_length`` counts them afterwards. If all of them are wrong, there are as many complaints by then, which take a hundred
    times the memory of what somebody sent.
    """

    def check(value: object) -> object:
        if isinstance(value, dict) and len(value) > count:
            raise ValueError(f"there are {len(value)}, and at most {count} are allowed")
        return value

    return BeforeValidator(check)


Digest = Annotated[str, Field(pattern=DIGEST_RE)]
IdentityId = Annotated[str, AfterValidator(_identity)]
InputPath = Annotated[str, AfterValidator(_input_path)]
OutputName = Annotated[str, AfterValidator(_output_name)]
Arg = Annotated[str, Field(max_length=MAX_ARG_CHARS), AfterValidator(_no_nul)]
EnvName = Annotated[str, AfterValidator(_env_name)]


class Model(BaseModel):
    """Strict, immutable, canonically serialisable."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, serialize_by_alias=True)

    def to_wire(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def to_canonical(self) -> bytes:
        return canonical_json(self.to_wire())

    @classmethod
    def from_wire(cls, value: Any) -> Self:
        return cls.model_validate(value)

    @classmethod
    def from_json(cls, data: bytes | str) -> Self:
        return cls.model_validate(parse_json(data))


class Limits(Model):
    """Hard limits, identical on every machine.

    ``fuel`` counts executed instructions (plus a charge per system call), not seconds, so running out of it is a
    reproducible fact about the unit and not a comment on somebody's laptop.
    """

    fuel: int = Field(default=1_000_000_000_000, ge=1, le=MAX_FUEL)
    memory_bytes: int = Field(default=512 * 2**20, ge=65_536, le=MAX_MEMORY_BYTES)
    output_bytes: int = Field(default=16 * 2**20, ge=0, le=2**30)


class Unit(Model):
    """A self-contained piece of work. Running it is a pure function of these fields."""

    runtime: str = Field(min_length=1, max_length=128)
    kernel: Digest
    args: list[Arg] = Field(default_factory=list, max_length=MAX_ARGS)
    env: Annotated[dict[EnvName, Arg], at_most(MAX_ARGS)] = Field(default_factory=dict, max_length=MAX_ARGS)
    files: Annotated[dict[InputPath, Digest], at_most(MAX_FILES)] = Field(default_factory=dict, max_length=MAX_FILES)
    limits: Limits = Field(default_factory=Limits)

    @model_validator(mode="after")
    def _paths_are_consistent(self) -> Self:
        check_no_path_conflicts(self.files)
        return self

    @property
    def key(self) -> str:
        """The unit's content address: equal keys mean interchangeable results."""
        return digest_object("unit", self.to_wire())

    @property
    def core_key(self) -> str:
        """Identity of the work, ignoring the two limits a successful kernel cannot notice: fuel and output size.

        Raising a limit for the three tasks that ran out must not throw away the 997 that finished.
        """
        wire = self.to_wire()
        wire["limits"] = {"memory_bytes": self.limits.memory_bytes}  # visible to the guest through memory.grow
        return digest_object("core", wire)

    @property
    def random_seed(self) -> bytes:
        """What the guest's random numbers derive from. Independent of every limit, so tuning one changes no results."""
        wire = self.to_wire()
        seed = digest_object("seed", {name: wire[name] for name in ("kernel", "args", "env", "files")})
        return bytes.fromhex(seed.removeprefix("sha256:"))


Reason = Literal[
    "exit",
    "out_of_fuel",
    "output_limit",
    "memory_limit",
    "invalid_module",
    "bad_import",
    "bad_export",
    "null_write",
    "missing_output",
    "trap:memory_out_of_bounds",
    "trap:table_out_of_bounds",
    "trap:indirect_call_to_null",
    "trap:bad_signature",
    "trap:integer_overflow",
    "trap:integer_division_by_zero",
    "trap:bad_conversion_to_integer",
    "trap:unreachable",
]


class Outcome(Model):
    """What running a unit produced. Every field is deterministic, so honest workers agree on every bit.

    ``outputs`` always lists ``stdout`` and ``stderr``, even when empty, and the files below ``/out`` when the kernel
    succeeded. The one exception is a certified outcome: see :meth:`certified`.
    """

    status: Literal["ok", "failed"]
    reason: Reason
    exit_code: int | None = Field(ge=0, le=2**32 - 1)
    fuel: int = Field(ge=0, le=MAX_FUEL)
    outputs: Annotated[dict[OutputName, Digest], at_most(MAX_OUTPUTS)]

    @model_validator(mode="after")
    def _status_matches_reason(self) -> Self:
        if (self.exit_code is None) == (self.reason == "exit"):
            raise ValueError("exit_code must be present exactly when the reason is 'exit'")
        if (self.status == "ok") != (self.exit_code == 0):
            raise ValueError("status is 'ok' exactly when the exit code is 0")
        return self

    @property
    def digest(self) -> str:
        return digest_object("outcome", self.to_wire())

    def certified(self, names: Iterable[str]) -> Outcome:
        """This outcome as it is reported under a certificate policy that vouches for ``names``.

        Only the outputs the policy names survive. Fuel is zeroed and everything else dropped, because a checker that
        never looks at them cannot stop a volunteer from planting a false number there. A success that lacks a named
        output is a failure; a failure stays what it is.
        """
        if self.status != "ok":
            return self
        wanted = set(names)
        if not wanted <= self.outputs.keys():
            streams = {name: digest for name, digest in self.outputs.items() if name in ("stdout", "stderr")}
            return Outcome(status="failed", reason="missing_output", exit_code=None, fuel=0, outputs=streams)
        kept = {name: self.outputs[name] for name in sorted(wanted)}
        return Outcome(status="ok", reason="exit", exit_code=0, fuel=0, outputs=kept)


# --- verification policies ------------------------------------------------------------------------------


class QuorumPolicy(Model):
    """Accept an outcome once ``quorum`` independent volunteers returned it bit for bit.

    The right choice when the claim is about the *work*: "there is no counterexample in this range".
    """

    mode: Literal["quorum"] = "quorum"
    quorum: int = Field(default=2, ge=1, le=9)


CHALLENGE_ENV: Final = "CSCI_CHALLENGE"
_RESERVED_ENV_PREFIX: Final = "CSCI_"


class Checker(Model):
    """A kernel that decides whether a claimed output is valid. Exit status 0 accepts, anything else rejects.

    It sees the original inputs at their original paths, plus the certified outputs under ``/claim``: the kernel's
    ``/out/fold.txt`` is ``/claim/out/fold.txt`` and its standard output is ``/claim/stdout``.

    Whoever runs the checker sets the environment variable ``CSCI_CHALLENGE`` to fresh random hex, which also reseeds
    the checker's random numbers. A probabilistic check therefore cannot be beaten by searching offline for a false
    claim that happens to pass. A valid claim must be accepted under every challenge.
    """

    kernel: Digest
    args: list[Arg] = Field(default_factory=list, max_length=MAX_ARGS)
    limits: Limits = Field(default_factory=Limits)


class CertificatePolicy(Model):
    """Accept one volunteer's outcome once a cheap checker has validated it.

    The right choice when the claim is about the *result*: "here is a fold with energy -9". Half the computing of a quorum,
    and anybody can check the result in no time.

    It does not license a different computation. Volunteers sign that they ran *this* kernel, and random audits hold them
    to it. Otherwise a lazy one could return a trivially valid answer for every seed, and a search would silently not
    happen. A certificate shows that the result is right, not that nothing better exists.
    """

    mode: Literal["certificate"] = "certificate"
    checker: Checker
    outputs: list[OutputName] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _outputs_are_canonical(self) -> Self:
        if self.outputs != sorted(set(self.outputs)):
            raise ValueError("outputs must be sorted and unique")
        check_no_path_conflicts(self.outputs)
        return self


Policy = Annotated[QuorumPolicy | CertificatePolicy, Field(discriminator="mode")]


def policy_digest(policy: QuorumPolicy | CertificatePolicy) -> str:
    return digest_object("policy", policy.to_wire())


# --- graphs ---------------------------------------------------------------------------------------------

MAX_NODES: Final = 50_000
_NODE_ID_RE: Final = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def _one_line(value: str) -> str:
    # Shown in other people's terminals and browsers, so no control characters, escape sequences or bidi tricks.
    if not is_plain(value):
        raise ValueError("must be a single line of printable characters")
    return value


def _paragraphs(value: str) -> str:
    if not is_plain(value.replace("\n", "")):
        raise ValueError("must contain only printable characters and line breaks")
    return value


def _web_url(value: str) -> str:
    if not value.startswith(("https://", "http://")) or not is_plain(value) or " " in value:
        raise ValueError("must be an http(s) URL")
    return value


NodeId = Annotated[str, Field(pattern=_NODE_ID_RE)]
Line = Annotated[str, Field(min_length=1, max_length=200), AfterValidator(_one_line)]
Text = Annotated[str, Field(max_length=10_000), AfterValidator(_paragraphs)]
Url = Annotated[str, Field(max_length=2000), AfterValidator(_web_url)]


class BlobRef(Model):
    """A file whose content is known when the graph is written."""

    blob: Digest


class OutputRef(Model):
    """A file that another node will produce."""

    node: NodeId
    output: OutputName


class Node(Model):
    """One task. A unit whose input files may still be waiting for other nodes."""

    id: NodeId
    kernel: Digest
    args: list[Arg] = Field(default_factory=list, max_length=MAX_ARGS)
    env: Annotated[dict[EnvName, Arg], at_most(MAX_ARGS)] = Field(default_factory=dict, max_length=MAX_ARGS)
    files: Annotated[dict[InputPath, BlobRef | OutputRef], at_most(MAX_FILES)] = Field(
        default_factory=dict, max_length=MAX_FILES
    )
    limits: Limits = Field(default_factory=Limits)
    policy: Policy = Field(default_factory=QuorumPolicy)

    @model_validator(mode="after")
    def _paths_are_usable(self) -> Self:
        check_no_path_conflicts(self.files)
        if any(path.split("/", 1)[0] == CLAIM_ROOT for path in self.files):
            raise ValueError("input paths below claim/ are reserved for checkers")
        if any(name.startswith(_RESERVED_ENV_PREFIX) for name in self.env):
            raise ValueError("environment variables starting with CSCI_ are reserved")
        if isinstance(self.policy, CertificatePolicy) and len(self.files) + len(self.policy.outputs) > MAX_FILES:
            raise ValueError(f"the checker gets all input files and the outputs, which may be {MAX_FILES} at most")
        return self

    def dependencies(self) -> set[str]:
        return {source.node for source in self.files.values() if isinstance(source, OutputRef)}


class KernelInfo(Model):
    """What volunteers and auditors get to know about a kernel besides its bytes."""

    digest: Digest
    source: Url | None = None


class Manifest(Model):
    """A complete, immutable description of a computation."""

    schema_: Literal["csci/manifest/v1"] = Field(default="csci/manifest/v1", alias="schema")
    runtime: str = Field(min_length=1, max_length=128)
    name: NodeId
    title: Line
    description: Text = ""
    url: Url | None = None
    contact: Line | None = None
    license: Line | None = None
    kernels: Annotated[dict[NodeId, KernelInfo], at_most(1000)] = Field(min_length=1, max_length=1000)
    nodes: list[Node] = Field(min_length=1, max_length=MAX_NODES, fail_fast=True)

    @property
    def digest(self) -> str:
        return digest_object("manifest", self.to_wire())

    def blobs(self) -> set[str]:
        """Every blob a hub must hold before it can run this manifest."""
        found = {info.digest for info in self.kernels.values()}
        for node in self.nodes:
            found |= {source.blob for source in node.files.values() if isinstance(source, BlobRef)}
        return found
