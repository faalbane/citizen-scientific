"""Random scripts of system calls with awkward arguments, performed by one small kernel.

Whatever a kernel asks for has to end in an outcome, and in the same one on every computer. An exception, a crash or a host
error is a bug. ``CSCI_FUZZ_SCRIPTS`` sets how many scripts to try.
"""

from __future__ import annotations

import os
import struct
from random import Random
from typing import Final

import pytest

from csci.canonical import digest_bytes
from csci.model import Outcome
from csci.runtime import engine
from csci.runtime.wasi import MODULE, SIGNATURES
from tests.conftest import make_unit, shared_engine, wat

GOLDEN_SCRIPTS = 150
GOLDEN_OUTCOMES = "sha256:510ca0959ccde41a8803055cb139f7ff24ddb4a81e07d3a6f28639b85478c452"

NAMES: Final = sorted(SIGNATURES)
RESULTS, MATERIAL, SCRIPT, MEMORY = 65536, 2 * 65536, 3 * 65536, 8 * 65536  # where things are in the kernel's memory
RECORD: Final = 80  # number of the function, then up to nine arguments, eight bytes each
CHECKSUM: Final = len(NAMES)  # not a function: end with a checksum of the memory as exit status


def _interpreter() -> bytes:
    """A kernel that performs the calls listed in ``in/script`` and remembers what each of them returned."""
    kinds = {"i": "i32", "I": "i64"}
    imports, cases = [], []
    for name in NAMES:
        params = " ".join(kinds[letter] for letter in SIGNATURES[name])
        result = "" if name == "proc_exit" else "(result i32)"
        imports.append(f'(import "{MODULE}" "{name}" (func ${name} (param {params}) {result}))')
        arguments = [f"(i64.load offset={8 + 8 * n} (local.get $at))" for n in range(len(SIGNATURES[name]))]
        arguments = [
            f"(i32.wrap_i64 {argument})" if letter == "i" else argument
            for letter, argument in zip(SIGNATURES[name], arguments, strict=True)
        ]
        call = f"(call ${name} {' '.join(arguments)})"
        cases.append(call if name == "proc_exit" else f"(local.set $result {call})")
    opened = " ".join(f"(block $case{index}" for index in reversed(range(len(NAMES) + 1)))
    bodies = "\n".join(f") {body} (br $next)" for body in cases)
    labels = " ".join(f"$case{index}" for index in range(len(NAMES) + 1))
    return wat(f"""(module {" ".join(imports)}
      (memory (export "memory") {MEMORY // 65536} 16)
      (data (i32.const 1024) "in/script")
      (func $checksum (result i32) (local $at i32) (local $sum i32)
        (local.set $at (i32.const {RESULTS}))
        (loop $words
          (local.set $sum (i32.mul (i32.xor (local.get $sum) (i32.load (local.get $at))) (i32.const 16777619)))
          (br_if $words (i32.lt_u (local.tee $at (i32.add (local.get $at) (i32.const 4))) (i32.const {MEMORY}))))
        (i32.or (local.get $sum) (i32.const 1)))
      (func (export "_start") (local $at i32) (local $end i32) (local $result i32) (local $n i32)
        (drop (call $path_open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const 9) (i32.const 0) (i64.const 2)
          (i64.const 0) (i32.const 0) (i32.const 1040)))
        (i32.store (i32.const 1044) (i32.const {MATERIAL}))
        (i32.store (i32.const 1048) (i32.const {MEMORY - MATERIAL}))
        (drop (call $fd_read (i32.load (i32.const 1040)) (i32.const 1044) (i32.const 1) (i32.const 1052)))
        (drop (call $fd_close (i32.load (i32.const 1040))))
        (local.set $at (i32.const {SCRIPT}))
        (local.set $end (i32.add (i32.const {MATERIAL}) (i32.load (i32.const 1052))))
        (loop $records
          (if (i32.ge_u (local.get $at) (local.get $end)) (then (return)))
          (block $next
            {opened} (br_table {labels} (i32.load (local.get $at)))
            {bodies}
            ) (call $proc_exit (call $checksum)))
          (i32.store (i32.add (i32.const {RESULTS}) (i32.shl (local.get $n) (i32.const 2))) (local.get $result))
          (local.set $n (i32.add (local.get $n) (i32.const 1)))
          (local.set $at (i32.add (local.get $at) (i32.const {RECORD})))
          (br $records))))""")


PATHS: Final = [
    *(
        b"out/a",
        b"out/b",
        b"tmp/x",
        b"in/data",
        b"in",
        b"out",
        b"tmp",
        b".",
        b"..",
        b"/",
        b"/out/a",
        b"out/d",
        b"out/d/e",
    ),
    *(
        b"out/d/e/f",
        b"out/../in/data",
        b"out/d/",
        b"a",
        b"e",
        b"e/f",
        b"../b",
        b"out/d/..",
        b"out/d/../a",
        b"",
        b"out//a",
    ),
    *(b"./out/./a", b"out/\xff\xfe", b"out/a\0b", b"out/" + b"n" * 255, b"out/" + b"n" * 256, b"out/" + b"x/" * 2045),
    *(b"y" * 4096, b"z" * 4097, b"out/sp ace", b"out/\xc3\xa9", b"tmp/../out/../../x", b"in/data/", b"tmp/x/.."),
]
NUMBERS: Final = [
    0,
    0,
    1,
    2,
    3,
    7,
    100,
    4096,
    2**20,
    2**28,
    2**31,
    2**32,
    2**62,
    2**63 - 1,
    2**63,
    2**64 - 100,
    2**64 - 1,
]
OFTEN: Final = {
    *("path_open", "fd_write", "fd_pwrite", "fd_read", "fd_pread", "fd_readdir", "fd_filestat_set_size", "poll_oneoff"),
    *("path_create_directory", "path_rename", "fd_renumber", "clock_time_get"),
}
Place = tuple[int, int]  # address and length, or address and number of elements


class _Script:
    """What a script works with, and how it picks arguments: mostly sensible ones, so that it gets somewhere."""

    def __init__(self, random: Random) -> None:
        self.random = random
        self.material = bytearray(65536)
        self._used = 0
        self.paths = [self._put(path, len(path)) for path in PATHS]
        self.buffers = [self._put(self._buffers(count), count) for count in (0, 1, 1, 1, 2, 3, 16, 1024)]
        self.events = [self._put(self._events(count), count) for count in (1, 1, 1, 2, 3, 8)]

    def _put(self, data: bytes, count: int) -> Place:
        self._used = -(-self._used // 8) * 8
        address, self._used = MATERIAL + self._used, self._used + len(data)
        self.material[address - MATERIAL : self._used] = data
        return address, count

    def _buffers(self, count: int) -> bytes:
        pick, below = self.random.choice, self.random.randrange
        out = bytearray()
        for _ in range(count):
            usual = (MATERIAL + below(65536), below(300))
            odd = [
                (below(MEMORY), below(5000)),
                (MEMORY - 8, 8),
                (MEMORY - 8, 9),
                (MEMORY, 0),
                (0, MEMORY),
                (2**32 - 1, 1),
            ]
            out += struct.pack("<II", *(usual if count > 3 or self.random.random() < 0.7 else pick(odd)))
        return bytes(out)

    def _events(self, count: int) -> bytes:
        pick, out = self.random.choice, bytearray()
        for _ in range(count):
            clock = struct.pack(
                "<IxxxxQQH6x", pick([0, 1, 1, 2, 4]), pick([*NUMBERS, 1767225600 * 10**9]), 0, pick([0, 0, 1])
            )
            file = struct.pack("<I28x", pick([0, 1, 3, 4, 5, 99]))
            kind = pick([0, 0, 0, 1, 2, 3])
            out += struct.pack("<QB7x", pick(NUMBERS), kind) + (clock if kind == 0 else file)
        return bytes(out)

    def _fd(self) -> int:
        return self.random.choice([0, 1, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 6, 7, 1023, 2**32 - 1])

    def _address(self) -> int:
        below = self.random.randrange
        return self.random.choice(
            [
                RESULTS + 32768 + below(32000),
                RESULTS + 32768 + below(32000),
                below(MEMORY),
                MEMORY - 4,
                MEMORY,
                2**32 - 1,
            ]
        )

    def _size(self) -> int:
        return self.random.choice([0, 1, 8, 24, 25, 64, 100, 4096, 65536, MEMORY, 2**31, 2**32 - 1])

    def _path(self) -> Place:
        return self.random.choice(self.paths) if self.random.random() < 0.97 else (self._address(), self._size())

    def arguments(self, name: str) -> list[int]:
        pick, base = self.random.choice, self.random.choice([3, 3, 3, 3, self._fd()])
        special = {
            "path_open": lambda: [
                *(
                    base,
                    pick([0, 1]),
                    *self._path(),
                    pick([0, 1, 1, 1, 1, 2, 4, 5, 8, 9, 15]),
                    pick([0, 2, 66, 66, 66, 64]),
                ),
                *(pick(NUMBERS), pick([0, 0, 0, 1, 31, 32]), self._address()),
            ],
            "fd_read": lambda: [self._fd(), *pick(self.buffers), self._address()],
            "fd_write": lambda: [self._fd(), *pick(self.buffers), self._address()],
            "fd_pread": lambda: [self._fd(), *pick(self.buffers), pick(NUMBERS), self._address()],
            "fd_pwrite": lambda: [self._fd(), *pick(self.buffers), pick(NUMBERS), self._address()],
            "fd_readdir": lambda: [base, self._address(), self._size(), pick([0, 0, 1, 2, 3, 2**63]), self._address()],
            "path_create_directory": lambda: [base, *self._path()],
            "path_remove_directory": lambda: [base, *self._path()],
            "path_unlink_file": lambda: [base, *self._path()],
            "path_rename": lambda: [base, *self._path(), base, *self._path()],
            "path_filestat_get": lambda: [base, 0, *self._path(), self._address()],
            "poll_oneoff": lambda: [(where := pick(self.events))[0], self._address(), where[1], self._address()],
            "clock_time_get": lambda: [pick([0, 0, 1, 1, 2, 3, 4]), 0, self._address()],
            "random_get": lambda: [self._address(), self._size()],
            "fd_seek": lambda: [self._fd(), pick(NUMBERS), pick([0, 1, 2, 3]), self._address()],
        }
        if name in special:
            return special[name]()
        fallback = {"i": self._address, "I": lambda: pick(NUMBERS)}
        return [self._fd() if n == 0 else fallback[letter]() for n, letter in enumerate(SIGNATURES[name])]

    def write(self) -> bytes:
        weights = [6 if name in OFTEN else 0.05 if name == "proc_exit" else 1 for name in NAMES]
        calls = [
            (name, self.arguments(name))
            for name in self.random.choices(NAMES, weights, k=self.random.choice([3, 10, 90]))
        ]
        if self.random.random() < 0.7:  # begin with a file to work with, as descriptor 4
            opened = RESULTS + 60000
            calls[:0] = [
                ("path_open", [3, 0, MATERIAL, len(PATHS[0]), 1, 66, 0, 0, opened]),
                ("fd_write", [4, *self.buffers[1], opened]),
            ]
        records = b"".join(
            struct.pack("<10Q", NAMES.index(name), *arguments, *[0] * (9 - len(arguments))) for name, arguments in calls
        )
        if self.random.random() < 0.5:
            records += struct.pack("<10Q", CHECKSUM, *[0] * 9)
        return bytes(self.material) + records


@pytest.fixture(scope="module")
def outcomes() -> list[Outcome]:
    interpreter = _interpreter()
    prepared = shared_engine(2**20)
    compiled = engine.precompile(prepared, interpreter)
    found = []
    for seed in range(int(os.environ.get("CSCI_FUZZ_SCRIPTS", GOLDEN_SCRIPTS))):
        files = {"in/script": _Script(Random(seed)).write(), "in/data": b"hello world" * 30}
        limits = {"fuel": 10**9, "memory_bytes": 2**20, "output_bytes": 2**20}
        unit = make_unit(interpreter, args=["a", "b\u00e9"], env={"PATH": "/bin", "X": "1"}, files=files, **limits)
        found.append(engine.execute(unit, interpreter, files, engine=prepared, compiled=compiled).outcome)
    return found


def test_every_script_ends_in_the_same_outcome_everywhere(outcomes: list[Outcome]) -> None:
    together = digest_bytes("\n".join(outcome.digest for outcome in outcomes[:GOLDEN_SCRIPTS]).encode())
    assert together == GOLDEN_OUTCOMES


def test_the_scripts_get_somewhere(outcomes: list[Outcome]) -> None:
    reasons = [outcome.reason for outcome in outcomes]
    assert reasons.count("exit") > len(outcomes) / 2
    assert len({outcome.digest for outcome in outcomes}) > len(outcomes) * 0.8
    assert sum(len(outcome.outputs) > 2 for outcome in outcomes) > len(outcomes) / 20, "some leave files behind"
