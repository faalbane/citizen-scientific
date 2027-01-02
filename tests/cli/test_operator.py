"""``csci hub ...``."""

from __future__ import annotations

import io
import json
import logging
import os
import re
import signal
import socket
import sqlite3
import sys
import tarfile
import time
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import csci.hub.server
from csci.checkpoint import Checkpoint
from csci.cli import operator
from csci.cli.console import logging_to_stderr
from csci.cli.errors import CliError
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.identity import Identity
from csci.protocol import RegisterRequest
from tests.cli.conftest import Cli, process, read_until
from tests.hub.old_hubs import unpack
from tests.hub.world import World, outcome_with, output_of, simple_graph

COLLEAGUE = Identity.from_seed(b"c" * 32).id
EVERYWHERE = "0.0.0.0"  # noqa: S104 - what an operator might type


@pytest.fixture
def directory(tmp_path: Path, cli: Cli) -> Path:
    path = tmp_path / "hub"
    assert cli("hub", "init", path, "--name", "Folding at Example University").status == 0
    return path


@pytest.fixture
def busy(tmp_path: Path) -> Iterator[World]:
    """A hub with some history, whose directory another process would have open."""
    world = World(tmp_path / "busy", audit_rate=0)
    world.submit(simple_graph(3))
    for name in ("alice", "bob"):
        world.work(world.join(name, approved=True))
    world.hub.log.publish()
    yield world
    world.hub.close()


# --- init -----------------------------------------------------------------------------------------------


def test_creating_a_hub(cli: Cli, tmp_path: Path, home: Path) -> None:
    result = cli("hub", "init", tmp_path / "hub", "--name", 'The "best" hub')
    assert result.status == 0
    assert HubConfig.load(tmp_path / "hub" / "hub.toml").name == 'The "best" hub'
    assert Identity.load(tmp_path / "hub" / "hub.pem").id in result.out
    for command in ("csci hub serve", "csci work http://", "csci submit GRAPH.py --hub"):
        assert command in result.out
    assert f"copy {tmp_path / 'hub' / 'hub.pem'} to a safe place" in result.err
    assert "start a new hub" in result.err
    me = Identity.load(home / "identity.pem").id
    assert f"{me}  created this hub" in cli("hub", "status", tmp_path / "hub").out

    again = cli("hub", "init", tmp_path / "hub")
    assert (again.status, again.err) == (2, f"csci: {tmp_path / 'hub'} is not empty\n")


@pytest.mark.parametrize(("gib", "largest_mib"), [(0.5, 128), (1, 512), (2, 1024), (4, 2048), (64, 2048)])
def test_a_new_hub_accepts_what_its_computer_can_check(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gib: float, largest_mib: int
) -> None:
    """On a small server, the system killed the hub's own checks, and computations failed because of that."""
    monkeypatch.setattr(operator, "total_memory", lambda: int(gib * 2**30))
    assert cli("hub", "init", tmp_path / "small").status == 0
    assert HubConfig.load(tmp_path / "small" / "hub.toml").referee_memory_bytes == largest_mib * 2**20


def test_a_computer_that_became_too_small(cli: Cli, directory: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(csci.hub.server, "serve", lambda *_: None)
    port = free_port()
    assert "Lower referee_memory_bytes" not in cli("hub", "serve", directory, "--port", port).err
    monkeypatch.setattr(operator, "total_memory", lambda: 2**30)
    result = cli("hub", "serve", directory, "--port", port)
    assert result.status == 0
    assert "Lower referee_memory_bytes or referee_cores in hub.toml." in result.err


def test_a_server_that_may_use_more_than_any_task_can(
    cli: Cli, directory: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    served: list[Path] = []
    monkeypatch.setattr(csci.hub.server, "serve", lambda where, *_: served.append(where))
    settings = directory / "hub.toml"
    settings.write_text(
        re.sub(r"(?m)^referee_memory_bytes = .*", f"referee_memory_bytes = {2**34}", settings.read_text())
    )
    assert cli("hub", "serve", directory, "--port", free_port()).status == 0
    assert served == [directory]


def test_a_hub_behind_a_proxy(cli: Cli, tmp_path: Path) -> None:
    networks = ("127.0.0.1", "172.30.0.0/24")
    options = [word for network in networks for word in ("--trusted-proxy", network)]
    assert cli("hub", "init", tmp_path / "hub", *options).status == 0
    assert HubConfig.load(tmp_path / "hub" / "hub.toml").trusted_proxies == networks
    typo = cli("hub", "init", tmp_path / "other", "--trusted-proxy", "caddy")
    assert typo.status == 2
    assert "'caddy' does not appear to be an IPv4 or IPv6 network" in typo.err
    assert not (tmp_path / "other").exists()


# --- serve ----------------------------------------------------------------------------------------------


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return int(listener.getsockname()[1])


@pytest.mark.slow
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_one_server_per_hub_and_an_orderly_end(cli: Cli, directory: Path) -> None:
    port, other = free_port(), free_port()
    for name in ("SIGTERM", "SIGINT"):  # the second round shows that the lock went with the first process
        with process("hub", "serve", directory, "--port", port) as server:
            output = read_until(server, "Ctrl-C stops it")
            assert f"Volunteers  csci work http://127.0.0.1:{port}\n" in output
            assert f"Dashboard   http://127.0.0.1:{port}/\n" in output
            assert Identity.load(directory / "hub.pem").id in output
            assert "Open to     anybody may contribute\nProxies     none\n" in output
            assert "Warning" not in output
            _wait_for(port)
            assert "Server       running" in cli("hub", "status", directory).out
            second = cli("hub", "serve", directory, "--port", other)
            assert second.status == 2
            assert "already being served by another process" in second.err
            server.send_signal(getattr(signal, name))
            rest, _ = server.communicate(timeout=60)
            assert rest.endswith("Stopped.\n")
            assert "Traceback" not in rest
            assert server.returncode == 0
    assert "Server       not running" in cli("hub", "status", directory).out


@pytest.mark.slow
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_the_lock_dies_with_the_process(directory: Path) -> None:
    with process("hub", "serve", directory, "--port", free_port()) as server:
        read_until(server, "Ctrl-C stops it")
        with pytest.raises(CliError), operator.serving_alone(directory):
            pass
        server.kill()
        server.wait()
        with operator.serving_alone(directory):
            pass


def _wait_for(port: int) -> None:
    for _ in range(600):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/hub", timeout=5) as answer:
                assert answer.status == 200
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("the hub does not answer")


def test_a_port_that_is_taken(cli: Cli, directory: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        result = cli("hub", "serve", directory, "--port", port)
    assert (result.status, result.out) == (2, "")
    assert result.err == f"csci: port {port} is already in use. Choose another one with --port.\n"


def test_an_address_this_computer_does_not_have(cli: Cli, directory: Path) -> None:
    result = cli("hub", "serve", directory, "--host", "203.0.113.7")
    assert result.status == 2
    assert "cannot listen on 203.0.113.7, port 8765: " in result.err
    assert "while attempting" not in result.err


def test_strangers_need_encryption(cli: Cli, directory: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(csci.hub.server, "serve", lambda *_: None)
    port = free_port()
    exposed = cli("hub", "serve", directory, "--host", EVERYWHERE, "--port", port)
    assert f"csci work http://ADDRESS-OF-THIS-COMPUTER:{port}\n" in exposed.out
    assert "listening on 0.0.0.0 without encryption" in exposed.err
    assert "trusted_proxies" in exposed.err
    assert "Warning" not in cli("hub", "serve", directory, "--port", port).err

    settings = directory / "hub.toml"
    settings.write_text(settings.read_text().replace("trusted_proxies = []", 'trusted_proxies = ["172.30.0.0/24"]'))
    assert "Warning" not in cli("hub", "serve", directory, "--host", EVERYWHERE, "--port", port).err


def test_hubs_that_cannot_be_served_say_why(cli: Cli, directory: Path) -> None:
    hub = Identity.load(directory / "hub.pem")
    (directory / "checkpoint").write_text(Checkpoint(hub.id, 7, b"\7" * 32).sign(hub), encoding="utf-8")
    rolled_back = cli("hub", "serve", directory)
    assert (rolled_back.status, rolled_back.out) == (2, "")
    assert "old backup" in rolled_back.err
    (directory / "checkpoint").unlink()

    settings = (directory / "hub.toml").read_text()
    (directory / "hub.toml").write_text(settings + "\nturbo = true\n")
    assert "turbo" in cli("hub", "serve", directory).err
    (directory / "hub.toml").write_text(settings)

    for name in ("hub.db", "hub.pem"):
        (directory / name).rename(directory / "elsewhere")
        for command in (["serve", directory], ["status", directory], ["backup", directory, directory / "x.tar"]):
            incomplete = cli("hub", *command)
            assert incomplete.status == 2
            assert f"{directory / name} is missing. Restore the hub from a backup" in incomplete.err
            assert not (directory / name).exists(), "a new one would look like tampering to every volunteer"
        (directory / "elsewhere").rename(directory / name)
    nowhere = cli("hub", "serve", directory / "nowhere")
    assert (nowhere.status, nowhere.out) == (2, "")
    assert "create a hub with `csci hub init`" in nowhere.err


def test_log_messages_are_shown_and_cannot_control_the_terminal(capsys: pytest.CaptureFixture[str]) -> None:
    logger = logging.getLogger("csci")
    before = list(logger.handlers), logger.level, logger.propagate
    with logging_to_stderr(logging.WARNING, "%(levelname)s %(message)s"):
        logging.getLogger("csci.http").warning("asked for %s", "/x\x1b[2J\r\nfake line")
        logging.getLogger("csci.http").info("not interesting")
    assert capsys.readouterr().err == "WARNING asked for /x [2J \nfake line\n"
    assert (list(logger.handlers), logger.level, logger.propagate) == before


@pytest.mark.slow
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_a_hub_that_is_watched_by_programs(directory: Path) -> None:
    """Every message is one line of JSON, from the first to the last, and the numbers are there as well."""
    port, numbers = free_port(), free_port()
    options = ("--port", port, "--log-format", "json", "--metrics", numbers, "--host", EVERYWHERE)
    with process("hub", "serve", directory, *options) as server:
        opening = json.loads(read_until(server, "is open"))
        assert opening["message"] == "Folding at Example University is open"
        assert (opening["level"], opening["logger"]) == ("info", "csci.hub")
        assert opening["hub"] == Identity.load(directory / "hub.pem").id
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", opening["time"])
        assert json.loads(read_until(server, "without encryption"))["level"] == "warning"
        _wait_for(port)
        with urllib.request.urlopen(f"http://127.0.0.1:{numbers}/metrics", timeout=5) as answer:
            assert b'csci_requests_total{kind="read",status="200"} 1\n' in answer.read()
        with socket.create_connection(("127.0.0.1", port)) as stranger:
            stranger.sendall(b"rubbish\r\n\r\n")
            stranger.recv(1000)
        server.send_signal(signal.SIGTERM)
        rest, _ = server.communicate(timeout=60)
        messages = [json.loads(line) for line in rest.splitlines()]
        assert server.returncode == 0
    assert any(message["logger"].startswith("uvicorn") for message in messages), "the web server's are among them"
    assert messages[-1]["message"] == "stopped"
    assert "127.0.0.1" not in rest, "nobody's address is written down"


def test_a_hub_that_cannot_start_says_so_in_the_same_way(cli: Cli, directory: Path) -> None:
    (directory / "hub.pem").unlink()
    result = cli("hub", "serve", directory, "--log-format", "json")
    assert (result.status, result.out) == (2, "")
    message = json.loads(result.err)
    assert message["level"] == "critical"
    assert "hub.pem is missing. Restore the hub from a backup" in message["message"]


def test_a_port_for_the_numbers_that_is_taken(cli: Cli, directory: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        taken = listener.getsockname()[1]
        result = cli("hub", "serve", directory, "--port", free_port(), "--metrics", f"127.0.0.1:{taken}")
    assert (result.status, result.out) == (2, "")
    assert result.err == f"csci: port {taken} is already in use. Choose another one with --metrics.\n"


# --- a newer csci ---------------------------------------------------------------------------------------


def test_a_hub_of_an_older_csci_is_brought_up_to_date(
    cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub, copy = tmp_path / "hub", tmp_path / "hub" / "before-upgrade-1.db"
    unpack(1, hub)
    look = cli("hub", "status", hub)
    assert look.status == 2
    assert f"bring it up to date: csci hub upgrade {hub}\n" in look.err
    assert not copy.exists(), "looking at a hub changes nothing"
    with operator.serving_alone(hub):
        busy = cli("hub", "upgrade", hub)
    assert (busy.status, copy.exists()) == (2, False)
    assert "already being served by another process" in busy.err
    done = cli("hub", "upgrade", hub)
    assert done.status == 0
    assert f"Delete {copy} once you are sure" in done.err
    assert copy.exists()
    assert "going-on" not in cli("hub", "status", hub).err
    assert cli("hub", "upgrade", hub).out == f"The database of the hub in {hub} is up to date.\n"

    unpack(1, tmp_path / "served")
    monkeypatch.setattr(csci.hub.server, "serve", lambda *_: None)
    assert cli("hub", "serve", tmp_path / "served", "--port", free_port()).status == 0
    assert (tmp_path / "served" / "before-upgrade-1.db").exists(), "serving does it by itself"


# --- people ---------------------------------------------------------------------------------------------


def test_authorizing_and_revoking(cli: Cli, directory: Path) -> None:
    assert cli("hub", "authorize", directory, COLLEAGUE).status == 0, "a note is optional"
    assert COLLEAGUE in cli("hub", "authorize", directory, COLLEAGUE, "--note", "Ada, room 12").out
    assert f"  {COLLEAGUE}  Ada, room 12\n" in cli("hub", "status", directory).out
    assert cli("hub", "revoke", directory, COLLEAGUE).status == 0
    assert COLLEAGUE not in cli("hub", "status", directory).out
    again = cli("hub", "revoke", directory, COLLEAGUE)
    assert again.status == 2
    assert "is not authorized here" in again.err
    typo = cli("hub", "authorize", directory, COLLEAGUE[:-1])
    assert typo.status == 2
    assert "is not a key" in typo.err


def test_the_operator_can_stop_anybodys_run(cli: Cli, busy: World) -> None:
    run = busy.submit(simple_graph(2, name="abuse", args=["abuse"]))
    done = cli("hub", "cancel", busy.root, run)
    assert (done.err, done.out) == ("", f"Cancelled {run}. Results that were already accepted stay public.\n")
    assert busy.run_state(run) == "cancelled"
    again = cli("hub", "cancel", busy.root, run)
    assert (again.status, again.err) == (2, "csci: there is nothing left to cancel, the run has ended: cancelled\n")
    assert cli("hub", "cancel", busy.root, "nothing-9").status == 2


def test_volunteers_are_found_by_the_first_digits_of_their_id(cli: Cli, busy: World) -> None:
    ids = {name: person.id.removeprefix("ed25519:") for name, person in busy.people.items()}
    listed = cli("hub", "volunteers", busy.root)
    for name, digits in ids.items():
        assert re.search(rf"^{digits[:12]}  {name} +other +3 +0 ", listed.out, re.MULTILINE)

    assert f"Approved alice ({ids['alice'][:12]})" in cli("hub", "approve", busy.root, ids["alice"][:5]).out
    suspended = cli("hub", "suspend", busy.root, f"ed25519:{ids['bob'][:5]}", "--reason", "asked for it")
    assert f"Suspended bob ({ids['bob'][:12]})" in suspended.out
    assert "suspended: asked for it" in cli("hub", "volunteers", busy.root).out
    assert "1 suspended" in cli("hub", "status", busy.root).out
    assert "is suspended already: asked for it" in cli("hub", "suspend", busy.root, ids["bob"], "--reason", "x").err
    assert "Reinstated bob" in cli("hub", "reinstate", busy.root, ids["bob"]).out
    assert "0 suspended" in cli("hub", "status", busy.root).out


def test_systems_whose_volunteers_are_overruled(cli: Cli, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """On a new hub nobody has a record yet. Here, everybody with one kind of processor gets the same wrong result."""
    world = World(tmp_path / "new", audit_rate=0.05)
    world.submit(simple_graph())
    for name, platform in (("odd-1", "linux-arm64"), ("odd-2", "linux-arm64"), ("usual", "linux-x86_64")):
        who = world.join(name)
        world.hub.register(who.id, RegisterRequest(name=name, platform=platform), name)
        world.work(who, None if name == "usual" else lambda _: outcome_with(b"odd"))
    assert "Overruled" not in cli("hub", "status", world.root).out
    world.referee()
    world.hub.close()
    assert "Overruled    2 volunteers within a day: 2 on linux-arm64\n" in cli("hub", "status", world.root).out
    assert "who works on linux-arm64: returned the same wrong result as another volunteer" in caplog.text


def test_a_prefix_has_to_be_unambiguous(cli: Cli, busy: World) -> None:
    for prefix in ("", "ed25519:", "zz", "%", "_"):
        result = cli("hub", "approve", busy.root, prefix)
        assert result.status == 2
        assert "no volunteer's id starts with" in result.err
    twins = ["ed25519:" + "ab" * 31 + end for end in ("01", "02")]
    with busy.hub.db.write() as tx:
        for twin in twins:
            tx.execute(
                "INSERT INTO workers (id, name, platform, status, network, created_at, seen_at) "
                "VALUES (?, 'twin', 'other', 'active', '', 0, 0)",
                (twin,),
            )
    result = cli("hub", "approve", busy.root, "abab")
    assert result.status == 2
    assert "fits several volunteers" in result.err
    assert all(twin in result.err for twin in twins)
    assert busy.one("SELECT approved FROM workers WHERE id = ?", twins[0]) == 0


# --- the circuit breaker --------------------------------------------------------------------------------


def test_siding_with_the_referee_takes_a_deliberate_yes(cli: Cli, tmp_path: Path) -> None:
    world = World(tmp_path / "torn", max_overruled_per_day=1, audit_rate=0.05)
    world.submit(simple_graph(2))
    for name in ("m1", "m2"):
        world.work(world.join(name, streak=9), lambda unit: outcome_with(b"shared lie about " + output_of(unit)))
    world.referee(limit=1)  # both are suspended for it, which is as many as the hub allows itself in a day
    for name in ("m3", "m4"):
        world.work(world.join(name, streak=9), lambda unit: outcome_with(b"another lie about " + output_of(unit)))
    world.referee(limit=1)
    assert world.one("SELECT count(*) FROM jobs WHERE review = 'operator'") == 1

    status = cli("hub", "status", world.root)
    assert f"csci hub trust-referee {world.root}" in status.err
    assert "1 task will wait" in status.err
    for answer in ("n\n", ""):
        refused = cli("hub", "trust-referee", world.root, answer=answer)
        assert refused.status == 2
        assert "some kind of computer calculates differently" in refused.out
        assert "nothing was changed" in refused.err
    assert world.one("SELECT count(*) FROM jobs WHERE review = 'operator'") == 1

    accepted = cli("hub", "trust-referee", world.root, answer="yes\n")
    assert accepted.status == 0
    assert "1 disputed task will be executed again" in accepted.out
    assert world.one("SELECT count(*) FROM jobs WHERE review = 'operator'") == 0
    assert "not waiting for this decision" in cli("hub", "trust-referee", world.root).out
    world.hub.close()


# --- backup ---------------------------------------------------------------------------------------------


def test_a_backup_of_a_hub_in_use_is_complete(cli: Cli, busy: World, tmp_path: Path) -> None:
    result = cli("hub", "backup", busy.root, tmp_path / "hub.tar")
    assert result.status == 0
    assert "Read again and found complete: 4 log entries, " in result.out
    assert f"csci hub restore {tmp_path / 'hub.tar'} NEW-DIRECTORY" in result.out
    assert "private key" in result.err
    if sys.platform != "win32":
        assert (tmp_path / "hub.tar").stat().st_mode & 0o777 == 0o600
    with tarfile.open(tmp_path / "hub.tar") as tar:
        assert {"hub.db", "hub.pem", "hub.toml", "checkpoint"} < set(tar.getnames())
        assert all(member.mode == 0o600 and member.uid == 0 for member in tar.getmembers())
    left = sorted(path.name for path in tmp_path.iterdir() if "hub.tar" in path.name or "backup" in path.name)
    assert left == ["hub.tar"]

    done = cli("hub", "restore", tmp_path / "hub.tar", tmp_path / "new" / "restored")
    assert done.status == 0
    assert f"Restored the hub {busy.hub.id} in " in done.out
    assert "--checkpoint FILE" in done.err, "nobody can know whether volunteers have seen more"
    hub = Hub(tmp_path / "new" / "restored")
    assert hub.id == busy.hub.id
    assert hub.config.name == HubConfig.load(busy.root / "hub.toml").name
    assert set(hub.blobs) == set(busy.hub.blobs)
    with hub.db.read() as copy, busy.hub.db.read() as original:
        assert hub.log.checkpoint(copy) == busy.hub.log.checkpoint(original)
    hub.close()
    assert [path.name for path in (tmp_path / "new").iterdir()] == ["restored"]


def test_what_a_plain_copy_would_lose(busy: World, tmp_path: Path) -> None:
    """The reason why there is a command for this: the newest entries are not in hub.db itself."""
    copy = tmp_path / "hub.db"
    copy.write_bytes((busy.root / "hub.db").read_bytes())
    with sqlite3.connect(copy) as database:
        try:
            entries = database.execute("SELECT count(*) FROM log").fetchone()[0]
        except sqlite3.OperationalError:
            entries = 0  # not even the tables
    assert entries < busy.one("SELECT count(*) FROM log")


def test_a_hub_may_go_on_while_it_is_copied(
    cli: Cli, busy: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever arrives meanwhile is either in the copy or not. In any case the copy is a hub that starts."""
    add, arrivals = tarfile.TarFile.add, iter(range(1000))

    def arrive() -> None:
        busy.submit(simple_graph(1, name=f"late-{next(arrivals)}"))
        busy.hub.log.publish()

    def add_slowly(self: tarfile.TarFile, *args: Any, **options: Any) -> None:
        arrive()
        add(self, *args, **options)
        arrive()

    monkeypatch.setattr(tarfile.TarFile, "add", add_slowly)
    assert cli("hub", "backup", busy.root, tmp_path / "hub.tar").status == 0
    monkeypatch.undo()
    assert next(arrivals) > 10
    assert cli("hub", "restore", tmp_path / "hub.tar", tmp_path / "restored").status == 0
    hub = Hub(tmp_path / "restored")  # refuses a database older than its checkpoint
    with hub.db.read() as tx:
        for row in tx.execute("SELECT digest FROM public_blobs").fetchall():
            assert row["digest"] in hub.blobs, "every file the database refers to comes with it"
    hub.close()


def test_backups_are_never_overwritten(cli: Cli, busy: World, tmp_path: Path) -> None:
    target = tmp_path / "hub.tar"
    target.write_text("precious")
    result = cli("hub", "backup", busy.root, target)
    assert result.status == 2
    assert "exists already" in result.err
    assert target.read_text() == "precious"
    assert "is not a directory" in cli("hub", "backup", busy.root, tmp_path / "nowhere" / "x.tar").err
    assert "does not exist" in cli("hub", "backup", tmp_path, tmp_path / "x.tar").err
    for option in (("--keep", 3), ("--every", "1h")):
        assert "need one, for several backups" in cli("hub", "backup", busy.root, tmp_path / "x.tar", *option).err
    assert not (tmp_path / "x.tar").exists()


def test_a_failed_backup_leaves_nothing(cli: Cli, busy: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(_: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    before = set(tmp_path.iterdir())
    result = cli("hub", "backup", busy.root, tmp_path / "hub.tar")
    assert (result.status, result.err) == (2, "csci: No space left on device\n")
    assert set(tmp_path.iterdir()) == before
    assert "Last backup  none" in cli("hub", "status", busy.root).out


@pytest.fixture
def backups_at(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[float]]:
    """What time it is for the command, and a place for backups."""
    (tmp_path / "backups").mkdir()
    now = [1_800_000_000.0]
    monkeypatch.setattr(operator.time, "time", lambda: now[0])
    yield now


def test_the_newest_backups_stay(cli: Cli, busy: World, tmp_path: Path, backups_at: list[float]) -> None:
    place, me = tmp_path / "backups", busy.hub.id[8:20]
    others = ["csci-0123456789ab-2026-01-01T000000Z.tar", "holiday.tar", f"csci-{me}-2026-02-31T000000Z.tar"]
    for name in others:
        (place / name).write_text("not ours")
    for day in range(5):
        backups_at[0] = 1_800_000_000 + day * 86400
        result = cli("hub", "backup", busy.root, place, "--keep", 2)
        assert result.status == 0
        assert ("Deleted" in result.out) == (day >= 2)
    kept = sorted(path.name for path in place.iterdir() if path.name not in others)
    assert kept == [f"csci-{me}-2027-01-18T080000Z.tar", f"csci-{me}-2027-01-19T080000Z.tar"]
    assert all((place / name).read_text() == "not ours" for name in others)
    assert "Last backup  20" in cli("hub", "status", busy.root).out


def test_a_bad_backup_pushes_out_no_good_one(cli: Cli, busy: World, tmp_path: Path, backups_at: list[float]) -> None:
    place = tmp_path / "backups"
    assert cli("hub", "backup", busy.root, place, "--keep", 1).status == 0
    (good,) = place.iterdir()
    (busy.root / "last-backup").unlink()
    busy.hub.blobs.delete(str(busy.one("SELECT digest FROM public_blobs WHERE size > 0")))
    backups_at[0] += 86400
    result = cli("hub", "backup", busy.root, place, "--keep", 1)
    assert result.status == 1
    assert "1 file that this hub has published, such as sha256:" in result.err
    assert good.exists()
    assert not (busy.root / "last-backup").exists(), "the monitoring hears of it as well"
    restored = cli("hub", "restore", max(place.iterdir()), tmp_path / "restored")
    assert restored.status == 1
    assert "1 published file had been lost before the backup was made." in restored.err


def test_backups_by_themselves(
    cli: Cli, busy: World, tmp_path: Path, backups_at: list[float], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One at once, one after every interval, and again soon if one fails. A restart does not make one more."""
    place, made, slept = tmp_path / "backups", [], []
    make = operator.backups.make

    def sometimes(directory: Path, target: Path, progress: Any) -> Any:
        made.append(backups_at[0] - 1_800_000_000)
        if len(made) == 2:
            raise OSError(28, "No space left on device")
        return make(directory, target, progress)

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        backups_at[0] += seconds
        if len(slept) % 40 == 0:
            raise KeyboardInterrupt  # how it is stopped

    monkeypatch.setattr(operator.backups, "make", sometimes)
    monkeypatch.setattr(operator.time, "sleep", sleep)
    first = cli("hub", "backup", busy.root, place, "--every", "12h", "--keep", 2)
    assert first.status == 130
    assert "No space left on device. Trying again in 10 min." in first.err
    assert made == [0, 12 * 3600, 12 * 3600 + 600, 24 * 3600 + 600, 36 * 3600 + 600]
    assert max(slept) == 3600, "a laptop that slept, or a clock that was set, must not delay it by half a day"
    again = cli("hub", "backup", busy.root, place, "--every", "12h", "--keep", 2)
    assert again.status == 130
    assert made[5] == 48 * 3600 + 600
    assert len(list(place.iterdir())) == 2


# --- restoring ------------------------------------------------------------------------------------------


@pytest.fixture
def archive(cli: Cli, busy: World, tmp_path: Path) -> Path:
    assert cli("hub", "backup", busy.root, tmp_path / "hub.tar").status == 0
    return tmp_path / "hub.tar"


def test_a_backup_older_than_what_volunteers_have_seen(cli: Cli, busy: World, archive: Path, tmp_path: Path) -> None:
    """They would take the hub for one that hides something, and no volunteer would ever come back."""
    seen = tmp_path / "seen"
    seen.write_bytes((busy.root / "checkpoint").read_bytes())
    fine = cli("hub", "restore", archive, tmp_path / "in-time", "--checkpoint", seen)
    assert (fine.status, fine.err) == (0, "")

    busy.submit(simple_graph(1, name="later", args=["later"]))
    busy.hub.log.publish()
    seen.write_bytes((busy.root / "checkpoint").read_bytes())
    refused = cli("hub", "restore", archive, tmp_path / "too-old", "--checkpoint", seen)
    assert refused.status == 2
    assert "others have seen a signed log of this hub with 5 entries, and" in refused.err
    assert "has only 4. " in refused.err
    assert not (tmp_path / "too-old").exists()

    stranger = Identity.generate()
    seen.write_text(Checkpoint(stranger.id, 1, b"\7" * 32).sign(stranger), encoding="utf-8")
    assert (
        "that is no checkpoint of the hub in"
        in cli("hub", "restore", archive, tmp_path / "x", "--checkpoint", seen).err
    )


def test_the_newer_checkpoint_is_kept(cli: Cli, busy: World, tmp_path: Path) -> None:
    """The one in the backup may be older than the database next to it, and older than what others have seen of that."""
    busy.submit(simple_graph(1, name="later", args=["later"]))  # nobody has asked for a checkpoint since
    assert cli("hub", "backup", busy.root, tmp_path / "hub.tar").status == 0
    older = (busy.root / "checkpoint").read_bytes()
    newest = busy.hub.log.publish()
    (tmp_path / "seen").write_text(newest, encoding="utf-8", newline="")
    for name, seen in (("newer", tmp_path / "seen"), ("older", tmp_path / "old")):
        (tmp_path / "old").write_bytes(older)
        assert cli("hub", "restore", tmp_path / "hub.tar", tmp_path / name, "--checkpoint", seen).status == 0
    assert (tmp_path / "newer" / "checkpoint").read_text(encoding="utf-8") == newest
    assert (tmp_path / "older" / "checkpoint").read_bytes() == older


def test_a_hub_is_never_restored_over_another(cli: Cli, busy: World, archive: Path, tmp_path: Path) -> None:
    before = (busy.root / "hub.toml").read_bytes()
    result = cli("hub", "restore", archive, busy.root)
    assert (result.status, result.err) == (2, f"csci: {busy.root} is not empty\n")
    assert (busy.root / "hub.toml").read_bytes() == before
    (tmp_path / "empty").mkdir()
    assert cli("hub", "restore", archive, tmp_path / "empty").status == 0


def rewritten(archive: Path, change: Callable[[dict[str, bytes]], None]) -> Path:
    with tarfile.open(archive) as tar:
        files = {member.name: tar.extractfile(member).read() for member in tar.getmembers()}  # type: ignore[union-attr]
    change(files)
    target = archive.with_name("changed.tar")
    with tarfile.open(target, "w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return target


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda files: files.pop("hub.pem"), "has no hub.pem"),
        (lambda files: files.pop("hub.db"), "has no hub.db"),
        (lambda files: files.update({"hub.db": b"SQLite" * 1000}), "database"),
        (lambda files: files.update({"hub.toml": b""}), "hub.toml is empty"),
        (lambda files: files.update({"../evil": b"x"}), "'../evil' does not belong there"),
        (lambda files: files.update({"blobs/../../evil": b"x"}), "does not belong there"),
        (lambda files: files.update({next(name for name in files if "blobs" in name): b"x"}), "is damaged in"),
        (lambda files: files.update({"checkpoint": b"x"}), "that is no checkpoint of the hub"),
    ],
)
def test_what_is_wrong_with_a_backup_is_found_before_it_is_needed(
    cli: Cli, archive: Path, tmp_path: Path, change: Callable[[dict[str, bytes]], None], reason: str
) -> None:
    result = cli("hub", "restore", rewritten(archive, change), tmp_path / "restored")
    assert result.status == 2
    assert reason in result.err
    assert not (tmp_path / "restored").exists()
    assert [path for path in tmp_path.iterdir() if path.name.startswith(".csci")] == []


def test_half_a_backup(cli: Cli, archive: Path, tmp_path: Path) -> None:
    data = archive.read_bytes()
    for size in (0, 700, len(data) // 2):
        (tmp_path / "half.tar").write_bytes(data[:size])
        assert cli("hub", "restore", tmp_path / "half.tar", tmp_path / "restored").status == 2, size
        assert not (tmp_path / "restored").exists()


def test_a_link_in_a_backup(cli: Cli, archive: Path, tmp_path: Path) -> None:
    with tarfile.open(archive, "a") as tar:
        link = tarfile.TarInfo("checkpoint")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
    assert "does not belong there" in cli("hub", "restore", archive, tmp_path / "restored").err


def test_restoring_what_an_older_csci_has_saved(cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unpack(1, tmp_path / "old")
    (tmp_path / "old" / "kept.json").unlink()
    with tarfile.open(tmp_path / "old.tar", "w") as tar:
        for path in sorted((tmp_path / "old").rglob("*")):
            if path.is_file():
                tar.add(path, path.relative_to(tmp_path / "old").as_posix())
    assert cli("hub", "restore", tmp_path / "old.tar", tmp_path / "restored").status == 0
    monkeypatch.setattr(csci.hub.server, "serve", lambda *_: None)
    assert cli("hub", "serve", tmp_path / "restored", "--port", free_port()).status == 0
    assert "2 running" in cli("hub", "status", tmp_path / "restored").out
