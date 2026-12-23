"""``csci work``, ``doctor`` and ``id``."""

from __future__ import annotations

import errno
import io
import os
import re
import signal
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from socket import gethostname
from typing import cast

import pytest

from csci import Graph, Limits, quorum
from csci.checkpoint import Checkpoint
from csci.cli import main, volunteer
from csci.cli.computations import submit_graph
from csci.cli.console import Console
from csci.cli.volunteer import Reporter
from csci.client import HubClient, KnownHubs
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.server import background_hub
from csci.identity import Identity, short_id
from csci.protocol import RegisterRequest
from csci.runtime import selftest
from csci.runtime.errors import HostError
from csci.runtime.sandbox import SandboxResult
from csci.worker import platform
from csci.worker.agent import Agent, Event
from tests.cli.conftest import ANYWHERE, Cli, RealHub, process, read_until
from tests.conftest import SPIN
from tests.hub.world import World, simple_graph
from tests.net.support import honest

ANOTHER_KEY = Identity.from_seed(b"x" * 32).id


@pytest.fixture
def without_lockdown(monkeypatch: pytest.MonkeyPatch) -> None:
    """A system whose kernel offers csci no second barrier, such as macOS."""
    run = volunteer.sandbox.run

    def unconfined(*args: object, **options: object) -> SandboxResult:
        return replace(run(*args, **options), lockdown=())  # type: ignore[arg-type]

    monkeypatch.setattr(volunteer.sandbox, "run", unconfined)


# --- csci work ------------------------------------------------------------------------------------------


def test_work_introduces_the_hub_and_counts_what_was_accepted(finished: RealHub, cli: Cli, home: Path) -> None:
    options = "--until-idle --cores 1 --memory 1G --max-task-time 30m".split()
    first = cli("work", finished.url, *options, ANYWHERE)
    assert first.status == 0
    assert "This computer calculates correctly" in first.out
    assert f"Hub        Test hub ({finished.url})" in first.out
    assert f"{short_id(finished.hub.id)}, first contact" in first.out
    assert "1 task at a time, 1.0 GiB of memory for all of them, 2.0 GiB of disk, 30 min per task" in first.out
    assert first.out.endswith(
        "Stopped after handing in 0 results. The hub has accepted 0 of yours so far. Thank you!\n"
    )
    assert "back it up" in first.err

    again = cli("work", finished.url, "--until-idle", ANYWHERE)
    assert "known to this computer" in again.out
    assert "back it up" not in again.err, "the key exists by now"
    names = [re.search(r"^Volunteer  (\S+), ed25519:", result.out, re.MULTILINE) for result in (first, again)]
    assert names[0] and names[1] and names[0][1] == names[1][1], "a random name is kept"


def test_a_volunteer_that_has_worked_hears_how_much_was_accepted(
    finished: RealHub, cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CSCI_HOME", str(finished.volunteer))
    monkeypatch.setenv("CSCI_HUB", finished.url)
    result = cli("work", "--until-idle", ANYWHERE)
    assert "The hub has accepted 4 of yours so far." in result.out
    assert "Volunteer  Ada [x](y), " in result.out, "a name chosen earlier is remembered"


def test_a_hub_that_says_nonsense_at_the_very_end() -> None:
    class Hub:
        def get_json(self, _path: str, _limit: int) -> object:
            return {"accepted": None}

    assert volunteer._summary(cast(HubClient, Hub()), Identity.generate(), 2) == "Stopped after handing in 2 results."


@pytest.mark.parametrize(
    ("group", "limits", "expected"),
    [
        ("0::/pod/app\n", {"pod/memory.max": "3000", "pod/app/memory.max": "max", "memory.max": "9000"}, 3000),
        ("9:cpu,cpuacct:/x\n4:memory:/pod\n0::/\n", {"memory/pod/memory.limit_in_bytes": "2000", "memory.max": "1"}, 1),
        (
            "9:cpu,cpuacct:/x\n4:memory:/host/only\n",
            {"memory/memory.limit_in_bytes": "2000", "cpu/memory.max": "1"},
            2000,
        ),
    ],
)
def test_the_memory_that_a_container_may_use(tmp_path: Path, group: str, limits: dict[str, str], expected: int) -> None:
    """In both versions of control groups. The kernel ends whoever uses more, whatever ``sysconf`` says there is."""
    for name, limit in limits.items():
        (tmp_path / "fs" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "fs" / name).write_text(limit + "\n")
    (tmp_path / "own").write_text(group)
    assert min(platform._memory_limits(tmp_path / "fs", tmp_path / "own")) == expected
    assert list(platform._memory_limits(tmp_path / "fs", tmp_path / "no such file")) == []


def test_the_random_name_reveals_nothing(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USER", "alice")
    name = volunteer._volunteer_name(None)
    assert re.fullmatch(r"[a-z]+-[a-z]+-\d{3}", name)
    assert volunteer._volunteer_name(None) == name
    assert volunteer._volunteer_name("Bob") == volunteer._volunteer_name(None) == "Bob"
    (home / "name").write_text("two\nlines")
    assert re.fullmatch(r"[a-z]+-[a-z]+-\d{3}", volunteer._volunteer_name(None)), "a damaged file is replaced"


def test_a_computer_that_calculates_differently_may_not_work(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selftest, "GOLDEN_PROBE_OUTCOME", "sha256:" + "0" * 64)
    result = cli("work", "http://127.0.0.1:1")
    assert result.status == 1
    assert "does not calculate like all others" in result.err
    assert "cannot reach" not in result.err, "the hub was not even asked"


def test_a_broken_sandbox_is_explained(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object, **__: object) -> None:
        raise HostError("crashed", "Traceback:\n  File 1\nOSError: landlock_restrict_self: Operation not permitted\n")

    monkeypatch.setattr(volunteer.sandbox, "run", fail)
    result = cli("work", "http://127.0.0.1:1")
    assert result.status == 1
    assert "the sandbox does not work on this computer: OSError: landlock_restrict_self" in result.err
    assert "File 1" not in result.err


def test_webassembly_alone_has_to_be_accepted_explicitly(cli: Cli, world: World, without_lockdown: None) -> None:
    refused = cli("work")
    assert refused.status == 1
    assert "nothing but WebAssembly" in refused.err
    assert "--wasm-only" in refused.err
    assert "Docker" in refused.err
    assert world.one("SELECT count(*) FROM workers") == 0

    accepted = cli("work", "--wasm-only", "--until-idle")
    assert accepted.status == 0
    assert "confined by WebAssembly only" in accepted.out


def test_too_little_memory_is_refused(cli: Cli) -> None:
    result = cli("work", "http://127.0.0.1:1", "--memory", "100M")
    assert result.status == 2
    assert "offer at least 320.0 MiB" in result.err


def test_the_defaults_leave_room_for_the_owner(monkeypatch: pytest.MonkeyPatch) -> None:
    for cores, memory, expected in ((8, 32, (4, 8)), (1, 2, (1, 1)), (3, 5, (1, 1.25)), (1, 1, (1, 0.75))):
        monkeypatch.setattr(volunteer, "usable_cores", lambda cores=cores: cores)
        monkeypatch.setattr(volunteer, "total_memory", lambda memory=memory: memory * 2**30)
        assert (volunteer.default_cores(), volunteer.default_memory() / 2**30) == expected
    assert volunteer.usable_cores is not platform.usable_cores, "or this test would test nothing"


def test_limits_reach_the_harness(cli: Cli, world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Agent] = []

    def note(agent: Agent) -> None:
        seen.append(agent)

    monkeypatch.setattr(Agent, "run", note)
    options = "--cores 3 --memory 5G --disk 512M --max-task-time 2h --tasks 7 --until-idle --name me".split()
    assert cli("work", *options, ANYWHERE).status == 0
    (agent,) = seen
    chosen = agent._options
    assert (chosen.slots, chosen.memory_bytes, chosen.task_seconds, chosen.max_tasks) == (3, 5 * 2**30, 7200, 7)
    assert chosen.disk_bytes == 2**29
    assert (chosen.name, chosen.until_idle) == ("me", True)


def test_a_suspended_volunteer_is_told_why(cli: Cli, world: World) -> None:
    world.submit(simple_graph())
    world.hub.register(world.scientist.id, RegisterRequest(name="me", platform="other"))
    world.hub.suspend(world.scientist.id, "too many wrong results")
    result = cli("work", "--until-idle", ANYWHERE)
    assert result.status == 2
    assert "the hub declined: this volunteer is suspended: too many wrong results" in result.err


def test_another_key_at_a_known_address_ends_everything(cli: Cli, world: World, home: Path) -> None:
    url = os.environ["CSCI_HUB"]
    KnownHubs(home / "known_hubs.json").pin(url, ANOTHER_KEY)
    result = cli("work", ANYWHERE)
    assert result.status == 2
    assert f"used to be hub {short_id(ANOTHER_KEY)} and now claims to be {short_id(world.hub.id)}" in result.err
    assert world.one("SELECT count(*) FROM workers") == 0


def test_a_rewritten_log_ends_everything(cli: Cli, world: World, home: Path) -> None:
    """The harness remembers a log that the hub signed and that its present log does not contain."""
    world.submit(simple_graph())
    assert cli("work", "--tasks", "1", "--until-idle", ANYWHERE).status == 0
    (seen,) = (home / "hub-logs").glob("*.checkpoint")
    seen.write_bytes(Checkpoint(world.hub.id, 1, b"\7" * 32).sign(world.hub.identity).encode("utf-8"))
    result = cli("work", ANYWHERE)
    assert result.status == 2
    assert "rewritten" in result.err
    assert "please send them to the project" in result.err


# --- what it prints -------------------------------------------------------------------------------------


def test_waiting_is_mentioned_once_per_reason(capsys: pytest.CaptureFixture[str]) -> None:
    reporter = Reporter(Console())
    for detail in (
        "1 being checked",
        "2 being checked",
        "2 being checked; 3 needs more memory",
        "9 being checked; 1 needs more memory",
    ):
        reporter(Event("waiting", detail=detail))
    reporter(Event("waiting", detail=""))
    lines = capsys.readouterr().out.splitlines()
    assert [line[10:] for line in lines] == [
        "waiting       1 being checked",
        "waiting       2 being checked; 3 needs more memory",
        "waiting       the hub has nothing to do at the moment",
    ]


def test_every_event_gets_a_line_and_running_tasks_are_counted(capsys: pytest.CaptureFixture[str]) -> None:
    reporter = Reporter(Console())
    for event, running in (
        (Event("started", "aaa"), 1),
        (Event("started", "bbb"), 2),
        (Event("offline", detail="cannot reach the hub"), 2),
        (Event("online"), 2),
        (Event("counted", "aaa", seconds=95), 1),
        (Event("started", "ccc"), 2),
        (Event("dropped", "bbb", "already\x1b[2J accepted"), 1),
        (Event("failed", "ccc", "timeout: stopped after 60 s"), 0),
    ):
        reporter(event)
        assert reporter.running == running
    lines = capsys.readouterr().out.splitlines()
    assert all(re.match(r"\d\d:\d\d:\d\d  \S", line) for line in lines)
    assert [line[10:] for line in lines] == [
        "started       aaa",
        "started       bbb",
        "interrupted   cannot reach the hub; will keep trying",
        "continuing    the hub is back",
        "handed in     aaa  after 2 min",
        "started       ccc",
        "not needed    bbb  already [2J accepted",
        "not finished  ccc  timeout: stopped after 60 s",
    ]


# --- signals --------------------------------------------------------------------------------------------


@pytest.mark.slow
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize(
    ("fuel", "signals", "said", "leases"),  # a task that was given back leaves no lease
    [
        (4 * 10**9, ["SIGINT"], ["press Ctrl-C again to stop now", "handed in"], ["voted"]),
        (10**13, ["SIGINT", "SIGINT"], ["press Ctrl-C again to stop now", "Stopping now", "not finished"], []),
        (10**13, ["SIGTERM"], ["Stopping now", "not finished"], []),
        (10**13, ["SIGHUP"], ["Stopping now", "not finished"], []),
    ],
    ids=["drain", "abandon", "terminate", "hang-up"],
)
def test_stopping(
    tmp_path: Path, home: Path, fuel: int, signals: list[str], said: list[str], leases: list[str]
) -> None:
    """A real process with a real task in its sandbox. Nothing may be left hanging, on either side."""
    Hub.create(tmp_path / "hub", "Test hub")
    graph = Graph("spin")
    graph.task("t", graph.kernel("spin", SPIN), limits=Limits(fuel=fuel, memory_bytes=2**20), verify=quorum(2))
    with background_hub(tmp_path / "hub", HubConfig(min_free_bytes=0)) as (hub, url):
        me = Identity.load_or_create(home / "identity.pem")
        hub.authorize(me.id, "me")
        submit_graph(HubClient(url, KnownHubs(tmp_path / "known.json"), me), graph)
        with process("work", url, "--cores", "1", ANYWHERE) as harness:
            output = read_until(harness, "started")
            first, *more = [getattr(signal, name) for name in signals]
            harness.send_signal(first)
            for number in more:  # not before the first has had its effect: equal signals that are pending become one
                output += read_until(harness, "press Ctrl-C again")
                harness.send_signal(number)
            output += harness.communicate(timeout=120)[0]
        assert harness.returncode == 0, output
        for text in said:
            assert text in output
        assert output.rstrip().endswith("Thank you!")
        with hub.db.read() as tx:
            assert [row["state"] for row in tx.execute("SELECT state FROM leases")] == leases


@pytest.mark.slow
@pytest.mark.skipif(sys.platform != "linux", reason="looks at processes in /proc")
@pytest.mark.parametrize("has_a_shell", [True, False])
def test_ctrl_z_pauses_the_tasks_as_well(tmp_path: Path, has_a_shell: bool) -> None:
    """The shell said "Stopped", and the sandboxes went on computing, without heartbeats and without a time limit.

    Without a shell, as in a window that was opened for this program alone, nobody could make it go on. It must not stop there.
    """

    def sandboxes() -> list[int]:
        tasks = Path(f"/proc/{harness.pid}/task").iterdir()
        return [int(pid) for task in tasks for pid in (task / "children").read_text().split()]

    def about(pid: int) -> list[str]:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()

    def states() -> set[str]:
        return {about(pid)[0] for pid in [harness.pid, *sandboxes()]}

    def wait_for(condition: Callable[[], bool]) -> None:
        deadline = time.monotonic() + 30
        while not condition():
            assert time.monotonic() < deadline, states()
            time.sleep(0.05)

    def compute() -> None:
        """Wait until both sandboxes have used more of the processor's time than now."""
        for pid in sandboxes():
            so_far = int(about(pid)[11])
            wait_for(lambda pid=pid, so_far=so_far: int(about(pid)[11]) > so_far)  # type: ignore[misc]

    Hub.create(tmp_path / "hub", "Test hub")
    graph = Graph("spin")
    kernel = graph.kernel("spin", SPIN)
    for number in range(2):
        limits = Limits(fuel=10**13, memory_bytes=2**20)
        graph.task(f"t{number}", kernel, args=[number], limits=limits, verify=quorum(2))
    with background_hub(tmp_path / "hub", HubConfig(min_free_bytes=0)) as (hub, url):
        me = Identity.load_or_create(tmp_path / "me.pem")
        hub.authorize(me.id, "me")
        submit_graph(HubClient(url, KnownHubs(tmp_path / "known.json"), me), graph)
        # A shell starts every program in a group of its own, and stays in the same session to look after it.
        options: dict[str, object] = {"process_group": 0} if has_a_shell else {"start_new_session": True}
        with process("work", url, "--cores", "2", ANYWHERE, **options) as harness:
            read_until(harness, "started")
            read_until(harness, "started")
            wait_for(lambda: len(sandboxes()) == 2)
            compute()
            harness.send_signal(signal.SIGTSTP)
            if has_a_shell:
                wait_for(lambda: states() == {"T"})
                harness.send_signal(signal.SIGCONT)
            else:
                time.sleep(1)
            wait_for(lambda: "T" not in states())
            compute()
            harness.send_signal(signal.SIGTERM)
            assert "Stopping now" in harness.communicate(timeout=60)[0]


def test_a_full_disk_costs_log_lines_and_no_tasks(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """`csci work >> log` ended at its next message when the disk was full, and threw away what it was computing."""
    world.submit(simple_graph(3))
    lost = []

    class Full(io.StringIO):
        def write(self, text: str) -> int:
            if re.match(r"\d\d:\d\d:\d\d", text):
                lost.append(text)
                raise OSError(errno.ENOSPC, "No space left on device")
            return super().write(text)

    monkeypatch.setattr(sys, "stdout", full := Full())
    monkeypatch.setattr(Agent, "_execute", lambda _, task: honest(task.grant.unit))
    assert main(["work", os.environ["CSCI_HUB"], "--cores", "1", "--tasks", "3", ANYWHERE]) == 0
    assert len(lost) >= 6, "started and handed in, three times"
    assert "Stopped after handing in 3 results." in full.getvalue()


def test_elsewhere_a_line_that_cannot_be_written_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whoever writes results to a full disk has to notice."""

    class Full(io.StringIO):
        def write(self, _: str) -> int:
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(sys, "stdout", Full())
    console = Console()
    with pytest.raises(OSError, match="No space left"):
        console.say("a result")


# --- csci doctor and csci id ----------------------------------------------------------------------------


def test_a_healthy_computer(cli: Cli) -> None:
    result = cli("doctor")
    assert result.status == 0
    for fact in ("Engine     wasmtime 51.0.0", "Self-test  passed", "billion instructions per second", "free"):
        assert fact in result.out
    if sys.platform == "linux":
        assert "seccomp" in result.out
        assert result.out.endswith("This computer is ready to contribute.\n")


def test_the_doctor_reveals_nothing_private(cli: Cli, home: Path) -> None:
    """People are asked to paste this into public bug reports."""
    cli("id")
    result = cli("doctor")
    shown = result.out + result.err
    for secret in (str(home), str(Path.home()), Identity.load(home / "identity.pem").id, gethostname()):
        assert secret not in shown


def test_a_computer_that_calculates_differently_is_unfit(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selftest, "GOLDEN_PROBE_OUTCOME", "sha256:" + "0" * 64)
    result = cli("doctor")
    assert result.status == 1
    assert "This computer must not contribute" in result.out
    assert "Overclocking and faulty memory" in result.out


def test_another_engine_is_unfit(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    def wrong_engine() -> None:
        raise HostError("unsupported", "wasmtime 51.0.0 is required, but 1.0 is installed")

    monkeypatch.setattr(volunteer, "check_engine_version", wrong_engine)
    result = cli("doctor")
    assert result.status == 1
    assert "pip install 'wasmtime==51.0.0'" in result.out


def test_a_system_without_a_second_barrier_is_fit_with_a_caveat(cli: Cli, without_lockdown: None) -> None:
    result = cli("doctor")
    assert result.status == 0, "macOS and Windows computers calculate as well as any"
    assert "Isolation  WebAssembly only" in result.out
    assert "--wasm-only" in result.out


def test_the_id_is_all_there_is_on_standard_output(cli: Cli, home: Path) -> None:
    first, second = cli("id"), cli("id")
    assert first.out == second.out == Identity.load(home / "identity.pem").id + "\n"
    assert str(home / "identity.pem") in second.err
    assert "Keep a copy" in second.err


def test_a_damaged_key_is_not_replaced(cli: Cli, home: Path) -> None:
    home.mkdir()
    (home / "identity.pem").write_text("not a key")
    result = cli("id")
    assert result.status == 2
    assert "does not hold a usable key" in result.err
    assert "backup" in result.err
    assert (home / "identity.pem").read_text() == "not a key"
