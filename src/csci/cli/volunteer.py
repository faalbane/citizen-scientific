"""Commands for volunteers: ``work``, ``doctor`` and ``id``."""

from __future__ import annotations

import argparse
import contextlib
import os
import platform
import queue
import re
import shutil
import signal
import threading
import time
from functools import cache
from importlib import metadata
from pathlib import Path
from typing import Final

import wasmtime

from csci import __version__
from csci.canonical import digest_bytes
from csci.cli.console import Console
from csci.cli.errors import BAD, FINE, CliError, gist
from csci.cli.locks import directory_of_our_own
from csci.cli.session import hub_address, own_identity, pinned_hubs
from csci.cli.signals import INTERRUPT, SUSPEND, TERMINATE, handling
from csci.cli.values import format_duration, format_size, parse_volunteer_name, plural
from csci.client import MAX_SMALL_BYTES, HubClient, HubRefused, HubUnreachable, printable
from csci.identity import Identity, short_id
from csci.model import Limits, Unit
from csci.paths import cache_dir, config_dir, identity_file
from csci.runtime import sandbox, selftest
from csci.runtime.abi import ENGINE_VERSION, RUNTIME_ID, WASM_PAGE
from csci.runtime.engine import check_engine_version
from csci.runtime.errors import HostError
from csci.runtime.sandbox import OVERHEAD_BYTES, SandboxResult
from csci.worker.agent import Agent, Event, Options
from csci.worker.platform import pseudonym, total_memory, usable_cores

GIB: Final = 2**30
DEFAULT_DISK: Final = 2 * GIB
DEFAULT_TASK_SECONDS: Final = 6 * 3600.0
SMALLEST_MEMORY: Final = 2 * OVERHEAD_BYTES  # below that, hardly any task fits next to the sandbox itself
MAX_INPUT_BYTES: Final = GIB
SELF_TEST_SECONDS: Final = 300.0
SPEED_FUEL: Final = 5 * 10**9

_BARRIERS: Final = {
    "landlock": "Landlock",
    "restricted token": "a restricted token",
    "lowest integrity level": "the lowest integrity level",
    "job object": "a job object",
}
# Each of these alone takes the rights to files and the network away. Landlock alone would leave most system calls open.
_SECOND_WALLS: Final = frozenset({"seccomp", "restricted token"})

ONLY_WEBASSEMBLY: Final = (
    "on this system, nothing but WebAssembly itself keeps tasks away from your files and your network, because the system does "
    "not let csci put up its second barrier. If that is good enough for you, add --wasm-only; if not, run csci in Docker, which "
    "brings the protection of Linux with it."
)


# --- this computer --------------------------------------------------------------------------------------


def self_test() -> SandboxResult:
    """Run the reference kernel in the real sandbox. Returns only if this computer gets the same result as all others."""
    unit, wasm, files = selftest.probe()
    try:
        check_engine_version()
        result = sandbox.run(unit, wasm, files, wall_seconds=SELF_TEST_SECONDS)
    except HostError as exc:
        advice = f" Run: pip install 'wasmtime=={ENGINE_VERSION}'" if exc.code == "unsupported" else ""
        raise CliError(f"the sandbox does not work on this computer: {gist(exc.message)}.{advice}", BAD) from exc
    if result.execution.outcome.digest != selftest.GOLDEN_PROBE_OUTCOME:
        raise CliError(
            "this computer does not calculate like all others: the self-test gave a different result. Overclocking and faulty "
            "memory are the usual reasons. If neither can be it, please report this with the output of csci doctor.",
            BAD,
        )
    return result


def isolation(lockdown: tuple[str, ...]) -> str:
    """What separates a task from the computer it runs on."""
    names = ["WebAssembly", *(_BARRIERS.get(name, name) for name in lockdown)]
    return f"{', '.join(names[:-1])} and {names[-1]}" if len(names) > 1 else "WebAssembly only"


def is_locked_down(lockdown: tuple[str, ...]) -> bool:
    """Whether the operating system confines the sandbox as well."""
    return not _SECOND_WALLS.isdisjoint(lockdown)


@cache
def _busy_loop() -> bytes:
    """A kernel that calculates until its fuel is gone, with the mix of arithmetic and memory accesses of a real one."""
    return bytes(
        wasmtime.wat2wasm("""
        (module
          (memory (export "memory") 1)
          (func (export "_start") (local $x i64) (local $at i32)
            (local.set $x (i64.const 88172645463325252))
            (loop $again
              (local.set $x (i64.xor (local.get $x) (i64.shl (local.get $x) (i64.const 13))))
              (local.set $x (i64.xor (local.get $x) (i64.shr_u (local.get $x) (i64.const 7))))
              (local.set $x (i64.xor (local.get $x) (i64.shl (local.get $x) (i64.const 17))))
              (local.set $at (i32.add (i32.const 1024) (i32.and (i32.wrap_i64 (local.get $x)) (i32.const 0x7ff8))))
              (local.set $x (i64.add (local.get $x) (i64.load (local.get $at))))
              (f64.store (local.get $at) (f64.add (f64.load (local.get $at)) (f64.convert_i64_s (local.get $x))))
              (br $again))))
        """)
    )


def _seconds_for(fuel: int) -> float:
    wasm = _busy_loop()
    limits = Limits(fuel=fuel, memory_bytes=WASM_PAGE, output_bytes=0)
    unit = Unit(runtime=RUNTIME_ID, kernel=digest_bytes(wasm), limits=limits)
    return sandbox.run(unit, wasm, {}, wall_seconds=SELF_TEST_SECONDS).wall_seconds


def measure_speed() -> float:
    """Fuel per second on one core, roughly. What it takes to start a sandbox is measured separately and left out."""
    startup = _seconds_for(1)
    return SPEED_FUEL / max(_seconds_for(SPEED_FUEL) - startup, 0.01)


def _free_memory() -> int | None:
    """Memory that can be used without pushing other programs out, or None if this system does not say."""
    try:
        text = Path("/proc/meminfo").read_text(encoding="ascii")
    except OSError:
        return None
    found = re.search(r"^MemAvailable: +(\d+) kB$", text, re.MULTILINE)
    return int(found[1]) * 1024 if found else None


def _free_disk() -> int:
    """Free space where downloads would go."""
    place = cache_dir().absolute()
    while not place.exists():
        place = place.parent
    return shutil.disk_usage(place).free


def default_cores() -> int:
    return max(1, usable_cores() // 2)


def default_memory() -> int:
    """A quarter, or as much as most tasks need, unless that is nearly everything there is."""
    total = total_memory()
    return max(total // 4, min(GIB, total * 3 // 4))


# --- csci work ------------------------------------------------------------------------------------------


def work(args: argparse.Namespace, console: Console) -> int:
    known = pinned_hubs()
    url = hub_address(args.hub, known, allow_http=args.allow_http)
    memory = args.memory or default_memory()
    if memory < SMALLEST_MEMORY:
        raise CliError(
            f"{format_size(memory)} is too little. The sandbox needs {format_size(OVERHEAD_BYTES)} per task for itself, so "
            f"offer at least {format_size(SMALLEST_MEMORY)}."
        )
    console.progress("Checking that this computer calculates correctly")
    lockdown = self_test().lockdown
    if not is_locked_down(lockdown) and not args.wasm_only:
        raise CliError(ONLY_WEBASSEMBLY, BAD)
    console.say(f"This computer calculates correctly. Tasks are confined by {isolation(lockdown)}.")

    identity, name = own_identity(console), _volunteer_name(args.name)
    options = Options(
        name=name,
        slots=args.cores or default_cores(),
        memory_bytes=memory,
        disk_bytes=args.disk,
        max_input_bytes=MAX_INPUT_BYTES,
        task_seconds=args.max_task_time,
        max_tasks=args.tasks,
        until_idle=args.until_idle,
    )
    is_new = known.get(url) is None
    client = HubClient(url, known, identity)
    with contextlib.closing(client):
        info = client.info()
        trust = "first contact, from now on only this key is trusted there" if is_new else "known to this computer"
        console.say(f"Hub        {info.name} ({url})")
        console.say(f"Hub key    {short_id(info.hub)}, {trust}")
        console.say(f"Volunteer  {name}, {identity.id}")
        console.say(
            f"Limits     {plural(options.slots, 'task')} at a time, {format_size(memory)} of memory for all of them, "
            f"{format_size(options.disk_bytes)} of disk, {format_duration(options.task_seconds)} per task"
        )
        # From here on, a line that cannot be written costs that line, and not the tasks in progress: the disk with the log
        # file may be full, or the terminal gone.
        console.may_lose_lines = True
        reporter = Reporter(console)
        state, compiled = config_dir() / "hub-logs", cache_dir() / "compiled"
        with directory_of_our_own(cache_dir()) as files:
            agent = Agent(client, identity, options, cache=files, compiled=compiled, state=state, on_event=reporter)
            supervise(agent, reporter, console)
        console.say(_summary(client, identity, agent.finished))
    return FINE


def _volunteer_name(chosen: str | None) -> str:
    """The name to show on hubs: chosen now, used before, or random. Never the user's or the computer's, for it is public."""
    file = config_dir() / "name"
    if chosen is None:
        with contextlib.suppress(OSError, argparse.ArgumentTypeError):
            return parse_volunteer_name(file.read_text(encoding="utf-8").strip())
    name = chosen or pseudonym()
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    file.write_text(name + "\n", encoding="utf-8")
    return name


def _summary(client: HubClient, identity: Identity, finished: int) -> str:
    session = f"Stopped after handing in {plural(finished, 'result')}."
    try:
        record = client.get_json(f"/v1/workers/{identity.id}", MAX_SMALL_BYTES)
    except (HubUnreachable, HubRefused) as exc:
        return f"{session} How many the hub has accepted is not known: {exc}"
    try:
        accepted = int(record["accepted"])
    except (KeyError, TypeError, ValueError):  # a hub that says nonsense is no reason for a traceback at the very end
        return session
    return f"{session} The hub has accepted {accepted:,} of yours so far. Thank you!"


class Reporter:
    """Turns what the harness does into lines, and keeps count of the tasks in progress."""

    def __init__(self, console: Console) -> None:
        self._console = console
        self._lock = threading.Lock()
        self._reason: str | None = None
        self.running = 0

    def __call__(self, event: Event) -> None:
        with self._lock:
            if event.kind == "started":
                self.running += 1
            elif event.kind in ("counted", "dropped", "failed"):
                self.running -= 1
            elif event.kind == "waiting":
                # The numbers change all the time. Only another reason is news.
                reason = re.sub(r"\d+", "", event.detail)
                if reason == self._reason:
                    return
                self._reason = reason
        self._console.say(f"{time.strftime('%H:%M:%S')}  {_sentence(event)}")


def _sentence(event: Event) -> str:
    detail = printable(event.detail)
    match event.kind:
        case "started":
            return f"started       {event.task}"
        case "counted":
            return f"handed in     {event.task}  after {format_duration(event.seconds)}"
        case "dropped":
            return f"not needed    {event.task}  {detail}"
        case "failed":
            return f"not finished  {event.task}  {detail}"
        case "waiting":
            return f"waiting       {detail or 'the hub has nothing to do at the moment'}"
        case "offline":
            return f"interrupted   {detail}; will keep trying"
        case "online":
            return "continuing    the hub is back"


def supervise(agent: Agent, reporter: Reporter, console: Console) -> None:
    """Run the harness until it is done, and pass on requests to stop.

    The harness gets a thread of its own. A signal interrupts the main thread wherever that happens to be. If it were inside
    the harness, the handler could wait forever for a lock that the interrupted code is holding.
    """
    requests: queue.SimpleQueue[int] = queue.SimpleQueue()  # may be used in a signal handler, unlike other queues
    errors: list[BaseException] = []

    def harness() -> None:
        try:
            agent.run()
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=harness, name="csci-harness", daemon=True)
    with handling((INTERRUPT, *TERMINATE, *SUSPEND), requests.put):
        thread.start()
        draining = False
        while thread.is_alive():
            try:
                received = requests.get(timeout=0.2)
            except queue.Empty:
                continue
            if received in SUSPEND:
                # The terminal has stopped nobody but us: every sandbox has a session of its own.
                with sandbox.paused():
                    ours = signal.signal(received, signal.SIG_DFL)
                    # Until somebody types fg or bg. In a window without a shell nobody could, and there the system ignores this.
                    os.kill(os.getpid(), received)
                    signal.signal(received, ours)
            elif received == INTERRUPT and not draining:
                draining = True
                agent.drain()
                if reporter.running:
                    tasks = plural(reporter.running, "task")
                    console.note(f"Finishing {tasks}, press Ctrl-C again to stop now and give them back.")
            else:
                agent.abandon()
                console.note("Stopping now. Unfinished tasks go back to the hub.")
                signal.signal(INTERRUPT, signal.SIG_DFL)  # and if even that takes too long, Ctrl-C ends the process
    if errors:
        raise errors[0]


# --- csci doctor ----------------------------------------------------------------------------------------


def doctor(_: argparse.Namespace, console: Console) -> int:
    """Everything here may end up in a public bug report, so it names no files and no users."""
    console.say(f"csci       {__version__}, Python {platform.python_version()}, {platform.platform()}")
    console.say(f"Engine     wasmtime {metadata.version('wasmtime')}, runtime {RUNTIME_ID}")
    try:
        lockdown = self_test().lockdown
    except CliError as problem:
        console.say("Self-test  failed", "red")
        console.explain(f"This computer must not contribute: {problem}", "red")
        return BAD
    console.say("Self-test  passed, with the same result as on every other computer")
    console.say(f"Isolation  {isolation(lockdown)}")
    console.say(f"Speed      about {measure_speed() / 1e9:.1f} billion instructions per second on one core")
    console.say(f"Cores      {usable_cores()}, of which csci work uses {default_cores()}")
    free = _free_memory()
    console.say(
        f"Memory     {format_size(total_memory())}{'' if free is None else f' ({format_size(free)} free)'}, of which csci work "
        f"uses {format_size(default_memory())}"
    )
    disk = _free_disk()
    console.say(f"Disk       {format_size(disk)} free, of which csci work uses up to {format_size(DEFAULT_DISK)}")
    if free is not None and free < default_memory():
        console.warn("little memory is free. Tasks may be stopped by the system; offer less with csci work --memory.")
    if disk < DEFAULT_DISK:
        console.warn("little disk space is free. Offer less with csci work --disk.")
    if not is_locked_down(lockdown):
        console.explain(f"This computer can contribute, but {ONLY_WEBASSEMBLY}", "yellow")
        return FINE
    console.say("This computer is ready to contribute.", "green")
    return FINE


# --- csci id --------------------------------------------------------------------------------------------


def show_id(_: argparse.Namespace, console: Console) -> int:
    """Only the id goes to standard output, so that it can be used in other commands."""
    identity = own_identity(console)
    console.say(identity.id)
    console.note(f"This is your public id. The private key that belongs to it is in {identity_file()}.")
    console.note("Keep a copy of that file in a safe place and show it to nobody: it cannot be replaced.")
    return FINE
