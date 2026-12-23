from __future__ import annotations

import pytest
from pydantic import ValidationError

from csci.bundle import BundleIndex
from csci.canonical import digest_bytes
from csci.dag import checker_unit
from csci.identity import Identity
from csci.model import (
    MAX_FILES,
    MAX_NODES,
    MAX_OUTPUTS,
    BlobRef,
    CertificatePolicy,
    Checker,
    Limits,
    Node,
    Outcome,
    QuorumPolicy,
    Unit,
    policy_digest,
)
from csci.protocol import LeaseReply
from csci.runtime import abi

D = digest_bytes(b"")


def unit(**changes: object) -> Unit:
    return Unit.from_wire({"runtime": abi.RUNTIME_ID, "kernel": D, **changes})


def test_too_many_members_are_one_mistake_and_not_a_million() -> None:
    """A complaint about each of them took a hundred times the memory of what somebody had sent, on hubs as well."""
    nonsense = {f"n{number}": [] for number in range(MAX_NODES + 1)}
    index = {"schema": "csci/bundle/v1", "hub": Identity.from_seed(b"h" * 32).id, "run": 0, "retracted": []}
    outcome = {"status": "ok", "reason": "exit", "exit_code": 0, "fuel": 0}
    for model, document in (
        (Unit, {"runtime": abi.RUNTIME_ID, "kernel": D, "files": nonsense}),
        (Unit, {"runtime": abi.RUNTIME_ID, "kernel": D, "env": nonsense}),
        (Outcome, {**outcome, "outputs": nonsense}),
        (LeaseReply, {"leases": [], "retry_after": 0, "drained": True, "waiting": nonsense}),
        (BundleIndex, {**index, "nodes": nonsense}),
        (BundleIndex, {**index, "nodes": {}, "retracted": [[]] * 1000}),
    ):
        with pytest.raises(ValidationError) as caught:
            model.from_wire(document)
        assert caught.value.error_count() == 1, model
    outputs = {f"out/{number}": D for number in range(MAX_OUTPUTS)}
    assert len(Outcome.from_wire({**outcome, "outputs": outputs}).outputs) == 1026
    with pytest.raises(ValidationError, match="there are 1027, and at most 1026 are allowed"):
        Outcome.from_wire({**outcome, "outputs": outputs | {"stdout": D}})


def test_names_of_outputs_leave_room_for_the_checkers_prefix() -> None:
    """With a longer one, a certificate policy could never be checked: `csci verify` ended without a verdict."""
    checker = Checker(kernel=D)
    longest = "out/" + "/".join(["p" * 248] * 4)
    assert len(longest) == 999
    policy = CertificatePolicy(checker=checker, outputs=[longest + "p"])
    done = Outcome(status="ok", reason="exit", exit_code=0, fuel=1, outputs=dict.fromkeys(policy.outputs, D))
    assert checker_unit(unit(), policy, done, "0" * 64).files == {f"claim/{longest}p": D}
    with pytest.raises(ValidationError, match="at most 1000 characters"):
        CertificatePolicy(checker=checker, outputs=[longest + "pp"])


def test_unit_key_is_a_pure_function_of_content() -> None:
    first = unit(files={"in/b": D, "in/a": D}, env={"B": "2", "A": "1"})
    second = unit(env={"A": "1", "B": "2"}, files={"in/a": D, "in/b": D})
    assert first.key == second.key
    assert Unit.from_json(first.to_canonical()) == first
    different = [
        unit(args=["x"]),
        unit(env={"A": "1"}),
        unit(files={"in/a": D}),
        unit(limits={"fuel": 5, "memory_bytes": 65536, "output_bytes": 0}),
        unit(runtime="other"),
        unit(kernel=digest_bytes(b"other")),
    ]
    assert len({first.key, unit().key, *(item.key for item in different)}) == 8


def test_digests_are_frozen() -> None:
    """Every receipt ever issued depends on these. If one changes, the protocol's version has to change with it."""
    frozen = unit(runtime="csci-wasi-1+wasmtime-51.0.0", args=["a"], env={"K": "v"}, files={"in/x": D})
    assert frozen.key == "sha256:c8a616a4323ea621da7080f506289cda013570880b4760531c1972100908d5c0"
    assert frozen.core_key == "sha256:5b77a37914631b755ff9115ab72d8be27e9779e26cc755b83e36cfd889d9b572"
    assert frozen.random_seed.hex() == "22e1fb7db57cbffc4ff54a9e1c9176d67238c320e49c9285ccf96d7cf095c7cc"
    outcome = Outcome(status="ok", reason="exit", exit_code=0, fuel=5, outputs={"stdout": D, "stderr": D})
    assert outcome.digest == "sha256:879025a6d6f6d07454fd3a7fae5768bcf15e4b953cb92dbfd71cdf678cc0bb6f"
    assert (
        policy_digest(QuorumPolicy(quorum=2))
        == "sha256:4bc3bcbe1fbb2396d523def47e9461f2cb9f3e0d1dae63f555f76e4a4cd23d7e"
    )


@pytest.mark.parametrize(
    "path",
    [
        "", "/in/a", "in//a", "in/", "in/../a", "./in/a", "in/.", "out/a", "tmp/a", "dev/null", "proc/self",
        "in/a b", "in/é", "in/a\n", "in/a\0", "in/" + "x" * 256, "a/" * 600 + "a",
    ],
)  # fmt: skip
def test_hostile_input_paths(path: str) -> None:
    with pytest.raises(ValidationError):
        unit(files={path: D})


def test_file_directory_conflicts() -> None:
    with pytest.raises(ValidationError, match="is a file"):
        unit(files={"in/a": D, "in/a/b": D})


@pytest.mark.parametrize("name", ["", "stdin", "in/a", "out", "out/", "out/../x", "/out/a", "stdout\n", "out/a\n"])
def test_hostile_output_names(name: str) -> None:
    with pytest.raises(ValidationError):
        Outcome(status="ok", reason="exit", exit_code=0, fuel=0, outputs={name: D})


@pytest.mark.parametrize(
    "changes",
    [
        {"kernel": D + "\n"},
        {"kernel": D.upper()},
        {"args": ["a\0b"]},
        {"args": ["\ud800"]},
        {"args": "abc"},
        {"args": [1]},
        {"env": {"A=B": "x"}},
        {"env": {"A\n": "x"}},
        {"env": {"A": "x\0"}},
        {"unknown": 1},
        {"limits": {"fuel": 0}},
        {"limits": {"fuel": "5"}},
        {"limits": {"fuel": True}},
        {"limits": {"memory_bytes": 2**40}},
    ],
)
def test_strictness(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        unit(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "ok", "exit_code": 1},
        {"status": "failed", "exit_code": 0},
        {"status": "ok", "exit_code": None},
        {"status": "failed", "reason": "out_of_fuel", "exit_code": 1},
        {"status": "failed", "reason": "trap: unreachable", "exit_code": None},
    ],
)
def test_contradictory_outcomes(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Outcome.from_wire({"status": "ok", "reason": "exit", "exit_code": 0, "fuel": 0, "outputs": {}, **changes})


def test_certificates_that_nobody_could_check() -> None:
    """The checker gets the inputs and the claimed outputs as files, so together they must be a possible set of files."""
    with pytest.raises(ValidationError, match="'out/a' is a file, so it cannot also contain 'out/a/b'"):
        CertificatePolicy(checker=Checker(kernel=D), outputs=["out/a", "out/a/b"])
    policy = CertificatePolicy(checker=Checker(kernel=D), outputs=["out/a", "stdout"])
    files = {f"in/{index}": BlobRef(blob=D) for index in range(MAX_FILES - 2)}
    Node(id="n", kernel=D, files=files, policy=policy)
    with pytest.raises(ValidationError, match="the checker gets all input files and the outputs"):
        Node(id="n", kernel=D, files={**files, "in/x": BlobRef(blob=D)}, policy=policy)


def test_models_are_immutable() -> None:
    with pytest.raises(ValidationError):
        Limits().fuel = 1  # type: ignore[misc]
