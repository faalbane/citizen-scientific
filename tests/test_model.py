from __future__ import annotations

import pytest
from pydantic import ValidationError

from csci.canonical import digest_bytes
from csci.model import Limits, Outcome, Unit
from csci.runtime import abi

D = digest_bytes(b"")


def unit(**changes: object) -> Unit:
    return Unit.from_wire({"runtime": abi.RUNTIME_ID, "kernel": D, **changes})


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


def test_unit_key_is_frozen() -> None:
    """Changing this value breaks every receipt ever issued. Bump the protocol version instead."""
    frozen = unit(args=["a"], env={"K": "v"}, files={"in/x": D})
    assert frozen.key == "sha256:6ff75999e33087529dbc5bd4222813063bd46306953bc3513c0d8d37a204b1b5"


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


def test_models_are_immutable() -> None:
    with pytest.raises(ValidationError):
        Limits().fuel = 1  # type: ignore[misc]
