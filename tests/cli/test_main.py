"""What all commands have in common: help, exit statuses and explained errors."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import ValidationError

import csci
from csci.blobs import BlobMissing
from csci.bundle import BundleError
from csci.cli import errors, main, parser, volunteer
from csci.cli.signals import TERMINATE, handling, raise_interrupt
from csci.client import HubBusy, HubKeyChanged, HubRefused, HubUnreachable, InsecureHub, KnownHubs
from csci.dag import GraphError
from csci.hub.backups import BackupError
from csci.hub.config import ConfigError
from csci.hub.core import NotFound
from csci.hub.log import LogRolledBack
from csci.hub.migrations import UpgradeError
from csci.kernels import BuildError
from csci.loader import LoadError
from csci.model import BlobRef
from csci.python import InterpreterError
from csci.runtime.errors import HostError
from csci.worker.witness import LogTampered
from tests.cli.conftest import Cli, RealHub, write_graph
from tests.hub.world import World, simple_graph

ROOT = Path(__file__).parents[2]


def commands(of: argparse.ArgumentParser, *path: str) -> Iterator[tuple[tuple[str, ...], argparse.ArgumentParser]]:
    """Every command and subcommand with its parser."""
    for action in of._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, below in action.choices.items():
                yield (*path, name), below
                yield from commands(below, *path, name)


ALL = dict(commands(parser.build_parser()))


# --- help -----------------------------------------------------------------------------------------------


def test_messages_name_commands_that_exist() -> None:
    """``csci ...`` in backticks in error messages and comments. tests/test_documentation.py does this for the manual."""
    used: set[str] = set()
    for module in (ROOT / "src" / "csci").glob("**/*.py"):
        used |= set(re.findall(r"`csci ((?:hub |kernel )?[a-z][a-z-]*)", module.read_text(encoding="utf-8")))
    assert {command for command in used if tuple(command.split()) not in ALL} == set()
    assert len(used) > 5


@pytest.mark.parametrize("path", ALL, ids=" ".join)
def test_every_command_explains_itself(cli: Cli, path: tuple[str, ...]) -> None:
    result = cli(*path, "--help")
    assert result.status == 0
    assert result.out.startswith(f"usage: csci {' '.join(path)}")
    if path not in {("hub",), ("kernel",)}:
        summary, _, about = str(ALL[path].description).partition("\n\n")
        assert summary, "what it does"
        assert about.strip(), "and what is worth knowing about it"
    documented = [action for action in ALL[path]._actions if action.option_strings != ["-h", "--help"]]
    assert all(action.help or isinstance(action, argparse._SubParsersAction) for action in documented)


def test_defaults_are_values_that_could_have_been_typed() -> None:
    """argparse converts a default that is a string, and refuses the whole command if that fails."""
    for path, command in ALL.items():
        for action in command._actions:
            if isinstance(action.default, str) and action.default != argparse.SUPPRESS and callable(action.type):
                assert action.type(action.default), (path, action.dest)


def test_every_command_has_a_line_in_the_overview() -> None:
    for of in (parser.build_parser(), ALL[("hub",)], ALL[("kernel",)]):
        (group,) = [action for action in of._actions if isinstance(action, argparse._SubParsersAction)]
        assert {choice.dest for choice in group._choices_actions} == group.choices.keys()
        assert all(choice.help for choice in group._choices_actions)


def test_version(cli: Cli) -> None:
    assert cli("--version").out == f"csci {csci.__version__}\n"


@pytest.mark.parametrize("arguments", [(), ("hub",), ("kernel",)])
def test_an_unfinished_command_gets_help(cli: Cli, arguments: tuple[str, ...]) -> None:
    result = cli(*arguments)
    assert (result.status, result.out) == (2, "")
    assert "commands:" in result.err


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["fold"], "invalid choice: 'fold'"),
        (["run"], "GRAPH.py"),
        (["work", "--memory", "4"], "'4' is not a size; write 512M or 4GiB, for example"),
        (["work", "--max-task-time", "soon"], "'soon' is not a duration"),
        (["work", "--cores", "0"], "'0' is not a whole number of at least 1"),
        (["work", "--name", "x" * 41], "a name is one line of 1 to 40 printable characters"),
        (["verify", "x.zip", "--replay", "some"], "'some' is neither 'all' nor a number of tasks"),
        (["verify", "x.zip", "--hub-key", "abc"], "'abc' is not a key"),
        (["verify", "x.zip", "--hub-key", "ed25519:" + "AB" * 32], "64 hexadecimal digits, all in lower case"),
        (["verify", "x.zip", "--hub-key", "ed25519:" + "00" * 32], "for which anybody can make signatures"),
        (["logs", "../etc", "x"], "cannot be the id of a run"),
        (["hub", "serve", "x", "--port", "99999"], "'99999' is not a port number"),
        (["hub", "suspend", "x", "y"], "--reason"),
        (["results", "x"], "-o"),
    ],
)
def test_usage_errors(cli: Cli, arguments: list[str], message: str) -> None:
    result = cli(*arguments)
    assert result.status == 2
    assert message in result.err


# --- the address of the hub -----------------------------------------------------------------------------


@pytest.mark.parametrize("command", [("work",), ("status",), ("cancel", "x-1"), ("results", "x-1", "-o", "x")])
def test_a_hub_has_to_be_named(cli: Cli, command: tuple[str, ...]) -> None:
    result = cli(*command)
    assert result.status == 2
    assert "no hub given" in result.err
    assert "CSCI_HUB" in result.err


@pytest.mark.parametrize(
    "address",
    [
        "http://localhost:port",
        "http://[::1",
        "ftp://x",
        "https://hub.example.org/runs",
        "http://a..b.localhost",
        "http://\u2603.local",
    ],
)
def test_an_address_that_cannot_be_one(cli: Cli, address: str) -> None:
    result = cli("status", "--hub", address)
    assert result.status == 2
    assert "is not a hub address" in result.err


def test_nobody_there(cli: Cli) -> None:
    result = cli("status", "--hub", "127.0.0.1:1")
    assert result.status == 2
    assert "cannot reach http://127.0.0.1:1" in result.err
    assert "try again later" in result.err


def test_the_first_contact_needs_encryption_and_later_ones_do_not(cli: Cli, home: Path) -> None:
    address = "http://hub.example.invalid"
    refused = cli("status", "--hub", address)
    assert refused.status == 2
    assert "is not encrypted" in refused.err
    assert "cannot reach" in cli("status", "--hub", address, "--allow-http").err
    KnownHubs(home / "known_hubs.json").pin(address, "ed25519:" + "ab" * 32)
    assert "cannot reach" in cli("status", "--hub", address).err, "its key is known, so nobody can pose as it"


def test_damaged_pins_are_not_silently_replaced(cli: Cli, home: Path) -> None:
    home.mkdir()
    (home / "known_hubs.json").write_text("{")
    result = cli("status", "--hub", "127.0.0.1:1")
    assert result.status == 2
    assert f"{home / 'known_hubs.json'} is damaged" in result.err
    assert (home / "known_hubs.json").read_text() == "{"


# --- errors ---------------------------------------------------------------------------------------------


def invalid() -> ValidationError:
    try:
        BlobRef.from_wire({"blob": "x"})
    except ValidationError as exc:
        return exc
    raise AssertionError


EXAMPLES: list[tuple[BaseException, str]] = [
    (HubUnreachable("cannot reach https://x: timed out"), "cannot reach https://x: timed out. Check the address"),
    (HubRefused(404, "no run x"), "the hub declined: no run x"),
    (HubBusy(507, "the hub says: low on disk space"), "the hub says: low on disk space. Try again later."),
    (HubKeyChanged("x used to be hub y"), "x used to be hub y"),
    (InsecureHub("x is not encrypted"), "x is not encrypted"),
    (LogTampered("This hub has rewritten its history."), "This hub has rewritten its history."),
    (LoadError("x.py does not exist"), "x.py does not exist"),
    (GraphError("duplicate task id 'x'"), "duplicate task id 'x'"),
    (BuildError("x.c:1:1: error: no"), "x.c:1:1: error: no"),
    (InterpreterError("cannot get the Python interpreter"), "cannot get the Python interpreter"),
    (BundleError("x is not a bundle"), "x is not a bundle"),
    (BlobMissing("sha256:12"), "blob sha256:12 is not stored here"),
    (HostError("timeout", "stopped after 5 s"), "timeout: stopped after 5 s"),
    (NotFound("no volunteer x"), "no volunteer x"),
    (ConfigError("hub.toml: no"), "hub.toml: no"),
    (LogRolledBack("it looks like an old backup"), "it looks like an old backup"),
    (UpgradeError("the database is damaged"), "the database is damaged"),
    (BackupError("x.tar has no hub.pem"), "x.tar has no hub.pem"),
    (sqlite3.OperationalError("database is locked"), "the hub's database cannot be used: database is locked"),
    (PermissionError(13, "Permission denied", "/x"), "/x: Permission denied"),
    (OSError(28, "No space left on device"), "No space left on device"),
    (invalid(), "received something that this version of csci does not understand (blob: String should match"),
]


@pytest.mark.parametrize(("error", "message"), EXAMPLES, ids=lambda value: type(value).__name__)
def test_expected_errors_become_sentences(
    cli: Cli, monkeypatch: pytest.MonkeyPatch, error: BaseException, message: str
) -> None:
    def fail(*_: object) -> int:
        raise error

    monkeypatch.setattr(volunteer, "doctor", fail)
    result = cli("doctor")
    assert result.status == 2
    assert result.err.startswith(f"csci: {message}")


def test_the_examples_cover_everything_that_is_explained() -> None:
    covered = {type(error) for error, _ in EXAMPLES} | {errors.CliError}
    assert all(any(issubclass(kind, explained) for kind in covered) for explained in errors.EXPLAINED)


def test_bugs_are_not_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object) -> int:
        raise ZeroDivisionError

    monkeypatch.setattr(volunteer, "doctor", fail)
    with pytest.raises(ZeroDivisionError):
        main(["doctor"])


def test_interruptions(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupt(*_: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(volunteer, "doctor", interrupt)
    result = cli("doctor")
    assert (result.status, result.err) == (130, "Interrupted.\n")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_ignored_signals_stay_ignored() -> None:
    """That is what lets ``nohup csci work`` go on when the terminal is closed."""
    ours = signal.getsignal(signal.SIGTERM)
    before = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        with handling(TERMINATE, raise_interrupt):
            try:
                signal.raise_signal(signal.SIGHUP)
            except KeyboardInterrupt:
                pytest.fail("a signal that was being ignored has had an effect")
            with pytest.raises(KeyboardInterrupt):
                signal.raise_signal(signal.SIGTERM)
        assert signal.getsignal(signal.SIGTERM) is ours
        assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, before)


# --- as a process ---------------------------------------------------------------------------------------


def shell(command: str, **environment: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-o", "pipefail", "-c", command],
        env={**os.environ, "PYTHON": sys.executable, **environment},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


needs_bash = pytest.mark.skipif(shutil.which("bash") is None or sys.platform == "win32", reason="needs a POSIX shell")


@needs_bash
def test_the_module_is_the_command() -> None:
    assert shell("$PYTHON -m csci --version").stdout == f"csci {csci.__version__}\n"
    result = shell("$PYTHON -m csci run nowhere.py")
    assert (result.returncode, result.stdout) == (2, "")
    assert result.stderr == "csci: nowhere.py does not exist\n"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes")
@pytest.mark.parametrize("unbuffered", ["", "1"])
@pytest.mark.parametrize("command", [["--help"], ["status"], ["run", "nowhere.py"], ["nonsense"], []])
def test_a_reader_that_has_seen_enough(finished: RealHub, command: list[str], unbuffered: str) -> None:
    """As in ``csci status | head``. An exit status of 1 would mean a traceback, and 120 that Python could not flush."""
    reader, writer = os.pipe()
    os.close(reader)
    try:
        for complaints in (subprocess.PIPE, writer):
            result = subprocess.run(
                [sys.executable, "-m", "csci", *command],
                stdout=writer,
                stderr=complaints,
                env={**os.environ, "CSCI_HUB": finished.url, "PYTHONUNBUFFERED": unbuffered},
                timeout=60,
                check=False,
            )
            assert result.returncode in (0, 2)
            assert b"Traceback" not in (result.stderr or b"")
            assert b"Broken" not in (result.stderr or b"")
    finally:
        os.close(writer)


@needs_bash
@pytest.mark.parametrize("closed", [">&-", "2>&-", ">&- 2>&-", "<&- >&- 2>&-"])
def test_outputs_that_are_closed(closed: str) -> None:
    """Some programs start others like this. ``None`` has no ``flush``, and the result was a traceback."""
    for command, status in ("--version", 0), ("nonsense", 2), ("run nowhere.py", 2):
        result = shell(f"$PYTHON -m csci {command} {closed}")
        assert (result.returncode, "Traceback" in result.stderr) == (status, False)


@needs_bash
@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs a device that is always full")
def test_a_full_disk() -> None:
    for command in "--help > /dev/full", "nonsense 2> /dev/full", "run nowhere.py 2> /dev/full":
        result = shell(f"$PYTHON -m csci {command}")
        assert (result.returncode, result.stderr) == (2, "")


@needs_bash
def test_a_terminal_with_a_small_character_set(tmp_path: Path) -> None:
    path = write_graph(tmp_path, "from csci import Graph\ngraph = Graph('g', title='Zoë 東京')\n")
    path.write_text(path.read_text(encoding="utf-8") + "graph.task('t', graph.kernel('k', b''))\n", encoding="utf-8")
    result = shell(f"$PYTHON -m csci run {path}", PYTHONIOENCODING="ascii")
    assert result.stdout.startswith("Zo? ??: 1 task")
    assert "Traceback" not in result.stderr


@needs_bash
def test_a_volunteer_needs_none_of_the_extras(tmp_path: Path) -> None:
    """What a plain ``pip install citizen-scientific`` gives: everything but serving, the demo and building kernels."""
    bare = tmp_path / "bare.py"
    bare.write_text(
        "import sys\n"
        "for name in ('starlette', 'uvicorn', 'ziglang'): sys.modules[name] = None\n"
        "from csci.cli import main\n"
        "raise SystemExit(main())\n"
    )
    for command in ("--help", "id", f"hub init {tmp_path / 'hub'}", f"hub status {tmp_path / 'hub'}"):
        assert shell(f"$PYTHON {bare} {command}").returncode == 0
    for command in ("demo", f"hub serve {tmp_path / 'hub'}"):
        result = shell(f"$PYTHON {bare} {command}")
        assert result.returncode == 2
        assert re.search(r"needs the package (starlette|uvicorn), which is not installed", result.stderr)
        assert "pip install 'citizen-scientific[hub]'" in result.stderr


def test_hostile_text_from_a_hub_stays_text(cli: Cli, world: World) -> None:
    """The cli fixture checks for escape sequences and carriage returns in everything that is printed."""
    run = world.submit(simple_graph())
    with world.hub.db.write() as tx:
        tx.execute("UPDATE runs SET title = ?, detail = ?", ("\x1b[2J\r\nPROVEN HERE.", "a\nb"))
    result = cli("status")
    assert "\nPROVEN HERE." not in result.out
    assert "\nPROVEN HERE." not in cli("status", run).out
