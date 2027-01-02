"""Seatbelt on macOS: what is left to native code that has escaped from WebAssembly, and how much memory it gets."""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from csci.runtime import lockdown_macos, sandbox
from csci.runtime.errors import HostError
from tests.conftest import HELLO, make_unit

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt is a part of macOS")

ROOT = Path(__file__).parents[2]
HOSTILE = Path(__file__).with_name("hostile_macos.py")
KEYCHAIN, PASSWORD = "test.keychain-db", "hunter2"  # as in hostile_macos.py
# Starts the hostile program like the harness would, with something in its own environment that is nobody else's business.
HARNESS = "import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:]).returncode and 1)"
ATTEMPTS, NEEDED = 65, 5
DESKTOP = {  # not there if nobody is logged in at the screen
    "reach the clipboard",
    "look into the clipboard",
    "reach the window server",
    "find out who is at the screen",
}


def python(script: str, *prefix: str) -> subprocess.CompletedProcess[str]:
    command = [*prefix, sys.executable, "-c", script]
    return subprocess.run(command, capture_output=True, text=True, check=False, timeout=100, cwd=ROOT)


def attempt_everything(wall: str) -> dict[str, str]:
    """What became of every attempt. One that ended the process has failed too, and another process tries the rest."""
    verdicts: dict[str, str] = {}
    with (
        tempfile.TemporaryDirectory(
            dir="/private/tmp"
        ) as place,  # a short path, as the address of a socket has to be one
        socket.create_server(("127.0.0.1", 0)) as server,
        socket.socket(socket.AF_UNIX) as local,
    ):
        local.bind(f"{place}/socket")
        local.listen()
        for listener in (server, local):
            threading.Thread(target=accept_everybody, args=(listener,), daemon=True).start()
        keychain = f"{place}/{KEYCHAIN}"
        for command in (
            ["create-keychain", "-p", "x", keychain],
            ["unlock-keychain", "-p", "x", keychain],
            ["add-generic-password", "-s", "csci", "-a", "test", "-w", PASSWORD, "-A", keychain],
        ):
            subprocess.run(["security", *command], check=True, capture_output=True)
        program = [
            sys.executable,
            "-c",
            HARNESS,
            sys.executable,
            str(HOSTILE),
            wall,
            place,
            str(server.getsockname()[1]),
        ]
        last: list[str] = []
        try:
            while True:
                completed = subprocess.run(
                    [*program, *last],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=100,
                    cwd=ROOT,
                    env={**os.environ, "PYTHONPATH": str(ROOT), "CSCI_TEST_SECRET": "hunter2"},
                )
                lines = [json.loads(line) for line in completed.stdout.splitlines()]
                assert lines, completed.stderr
                for line in lines:
                    verdicts |= line
                if completed.returncode == 0:
                    return verdicts
                last = list(lines[-1])
                assert verdicts[last[0]] == "began", completed.stderr
                verdicts[last[0]] = "ended the process"
        finally:
            subprocess.run(["security", "delete-keychain", keychain], check=False, capture_output=True)


def accept_everybody(listener: socket.socket) -> None:
    while True:
        try:
            listener.accept()[0].close()
        except OSError:  # the test is over
            return


def test_native_code_gets_nowhere() -> None:
    """Assume WebAssembly has already been escaped and native code runs in the sandbox process."""
    free, confined = attempt_everything("free"), attempt_everything("confined")
    needed = {name for name in free if name.startswith("CONTROL")}
    assert (len(free), len(needed)) == (ATTEMPTS, NEEDED)
    nobody_is_there = DESKTOP if free["find out who is at the screen"] != "ALLOWED" else set()
    pointless = {
        name: verdict for name, verdict in free.items() if verdict != "ALLOWED" and name not in nobody_is_there
    }
    assert pointless == {}, "what does not even work without the wall shows nothing"
    assert confined.keys() == free.keys()
    assert {name for name, verdict in confined.items() if verdict == "ALLOWED"} == needed


@pytest.mark.parametrize(
    ("profile", "why"),
    [
        ("(version 99)", "this macOS does not know the language of the profile"),
        ("(version 3)(deny default)(allow syscall-unix (syscall-number SYS_no_such_call))", "nor a word of it"),
        ("(version 1)(allow default)", "the profile is in force, but it does not keep anybody from opening files"),
        ("(version 1)(allow default)(deny file*)", "nor from making system calls that are not on the list"),
    ],
)
def test_a_wall_that_does_not_stand_is_not_claimed(profile: str, why: str) -> None:
    """Then csci can only be used with --wasm-only, but it must be possible to find that out."""
    completed = python(f"""
from csci.runtime import lockdown, lockdown_macos
lockdown_macos.profile = lambda: {profile!r}
print(lockdown.apply())
""")
    assert completed.stdout == "[]\n", (why, completed.stderr)


def test_inside_another_sandbox() -> None:
    """Nobody can change into a second one, for example in the terminal of a program that confines what it starts."""
    script = "from csci.runtime import lockdown; print(lockdown.apply())"
    assert python(script).stdout == "['seatbelt']\n"
    outer = "(version 1)(allow default)(deny network*)"
    completed = python(script, "/usr/bin/sandbox-exec", "-p", outer)
    assert completed.stdout == "[]\n", completed.stderr


def test_every_name_in_the_profile_is_one_that_macos_knows() -> None:
    """A name that is not known is left out, because not every macOS has all of them. So nobody would notice a wrong one."""
    completed = python("""
import ctypes
from csci.runtime import lockdown_macos
library = ctypes.CDLL("/usr/lib/libsandbox.1.dylib")
library.sandbox_init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
def is_known(rule):
    complaint = ctypes.c_char_p()
    assert library.sandbox_init(f"(version 3){rule}(the-end)".encode(), 0, ctypes.byref(complaint)) != 0
    return "the-end" in complaint.value.decode()
for name in lockdown_macos._SYSTEM_CALLS:
    if not is_known(f"(allow syscall-unix (syscall-number SYS_{name}))"): print(name)
for name in lockdown_macos._MACH_TRAPS:
    if not is_known(f"(allow syscall-mach (machtrap-number MSC_{name}))"): print(name)
""")
    assert completed.returncode == 0, completed.stderr
    assert set(completed.stdout.split()) <= {"map_with_linking_np", "mach_vm_reclaim_update_kernel_accounting_trap"}


# --- memory ---------------------------------------------------------------------------------------------


def test_the_harness_stops_a_process_that_takes_too_much(monkeypatch: pytest.MonkeyPatch) -> None:
    """macOS would let it have everything."""
    script = """
import mmap, time
kept = []
for _ in range(300):
    kept.append(mmap.mmap(-1, 2**23))
    kept[-1].write(b"x" * 2**23)
time.sleep(100)
"""
    monkeypatch.setattr(sandbox, "_command", lambda: [sys.executable, "-c", script])
    with pytest.raises(HostError) as caught:
        sandbox.run(make_unit(HELLO, memory_bytes=2**20), HELLO, {}, wall_seconds=60)
    assert caught.value.code == "crashed"
    found = re.match(r"this takes more than the (\d+) MiB .* \(.*: it was stopped at (\d+) MiB\)", caught.value.message)
    assert found is not None, caught.value.message
    limit, stopped = map(int, found.groups())
    assert limit < stopped < 2400


@pytest.mark.parametrize("name", lockdown_macos._CRASHES)
def test_a_crash_leaves_nothing_behind(name: str) -> None:
    """macOS would write a report into the home directory of the volunteer, and open a window for it."""
    completed = python(f"""
import os, signal
from csci.runtime import lockdown_macos
lockdown_macos.end_without_a_report()
os.kill(os.getpid(), signal.{name})
os.pause()
""")
    assert completed.returncode == getattr(signal, name), "it exits by itself and is not ended by the signal"


def test_the_profile_allows_nothing_but_calls() -> None:
    """Every rule but the first is about a system call or a trap, and by its name."""
    first, second, *rules = lockdown_macos.profile().splitlines()
    assert (first, second) == ("(version 3)", "(deny default (with no-report))")
    rule = r"\(if \(defined\? '(\w+)\) \(allow (syscall-unix \(syscall-number|syscall-mach \(machtrap-number) \1\)\)\)"
    assert all(re.fullmatch(rule, line) for line in rules)
