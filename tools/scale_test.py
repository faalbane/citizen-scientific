"""The public test: one hub, and every computer that can be had, work on a computation whose result others have published.

    uv run --extra hub python tools/scale_test.py hub DIR --tunnels 2     # one computer, which only keeps the books
    uv run python tools/scale_test.py volunteer DIR --address FILE        # every other computer
    uv run --extra hub python tools/scale_test.py rehearse DIR            # all of it in small, on this computer

docs/scale-test.md explains it, and .github/workflows/scale-test.yml does it with the computers of GitHub.

The hub is `csci hub serve`, the volunteers are `csci work`, and the computation is examples/primes. What is in this file only
starts them, watches, and compares. Two kinds of volunteers misbehave on purpose: some lie, and some disappear.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import platform
import random
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

import httpx

from csci import __version__
from csci.canonical import digest_bytes
from csci.client import HubClient, HubRefused, HubUnreachable, KnownHubs, printable
from csci.identity import Identity
from csci.loader import example_path, load_graph
from csci.model import Outcome
from csci.protocol import LeaseGrant
from csci.runtime.sandbox import SandboxResult
from csci.sdk import Graph
from csci.worker.agent import Agent
from csci.worker.platform import platform_name, usable_cores

ROOT: Final = Path(__file__).resolve().parents[1]
CSCI: Final = (sys.executable, "-m", "csci")
GRAPH: Final = "primes"
FAN_IN: Final = 50  # two rounds of merging are enough for 2,500 pieces, so the end does not take long

# The program that makes a hub reachable from outside without an account, from https://github.com/cloudflare/cloudflared.
TUNNEL_VERSION: Final = "2026.12.2"
TUNNEL_FILES: Final = {
    "linux-x86_64": ("cloudflared-linux-amd64", "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2"),
    "linux-arm64": ("cloudflared-linux-arm64", "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947"),
}
TUNNEL_ADDRESS: Final = re.compile(r"https://([a-z0-9-]+)\.trycloudflare\.com")

LIAR: Final = "mallory"  # what the liars are called, so that everybody can follow them on the dashboard
HONEST_AT_FIRST: Final = 12  # results a liar returns unchanged, to earn a good record
PRESENT_SECONDS: Final = 90.0  # who was heard of since then counts as present
MEMORY_PER_CORE: Final = 600  # MiB
OVER: Final = frozenset({"succeeded", "failed", "cancelled", "retracted"})

# --- what others have published --------------------------------------------------------------------------

# The number of primes (https://oeis.org/A006880) and of twin primes (https://oeis.org/A007508) below 10^n.
PRIMES: Final = {
    6: 78498, 7: 664579, 8: 5761455, 9: 50847534, 10: 455052511, 11: 4118054813, 12: 37607912018, 13: 346065536839,
    14: 3204941750802,
}  # fmt: skip
TWINS: Final = {
    6: 8169, 7: 58980, 8: 440312, 9: 3424506, 10: 27412679, 11: 224376048, 12: 1870585220, 13: 15834664872,
    14: 135780321665,
}  # fmt: skip
# The record gaps (https://oeis.org/A005250) and the primes that they follow (https://oeis.org/A002386).
GAPS: Final = {
    2: 1, 3: 2, 7: 4, 23: 6, 89: 8, 113: 14, 523: 18, 887: 20, 1129: 22, 1327: 34, 9551: 36, 15683: 44, 19609: 52,
    31397: 72, 155921: 86, 360653: 96, 370261: 112, 492113: 114, 1349533: 118, 1357201: 132, 2010733: 148, 4652353: 154,
    17051707: 180, 20831323: 210, 47326693: 220, 122164747: 222, 189695659: 234, 191912783: 248, 387096133: 250,
    436273009: 282, 1294268491: 288, 1453168141: 292, 2300942549: 320, 3842610773: 336, 4302407359: 354,
    10726904659: 382, 20678048297: 384, 22367084959: 394, 25056082087: 456, 42652618343: 464, 127976334671: 468,
    182226896239: 474, 241160624143: 486, 297501075799: 490, 303371455241: 500, 304599508537: 514, 416608695821: 516,
    461690510011: 532, 614487453523: 534, 738832927927: 540, 1346294310749: 582, 1408695493609: 588,
    1968188556461: 602, 2614941710599: 652, 7177162611713: 674, 13829048559701: 716, 19581334192423: 766,
    42842283925351: 778, 90874329411493: 804,
}  # fmt: skip


def compared(limit: int, text: str) -> list[dict[str, Any]]:
    """The output of the last task next to the published values, for a ``limit`` that is a power of ten."""
    found = {key: int(value) for key, value in re.findall(r"^(primes|twins) (\d+)$", text, re.MULTILINE)}
    gaps = {int(after): int(width) for width, after in re.findall(r"^gap (\d+) after (\d+)$", text, re.MULTILINE)}
    expected_gaps = {after: width for after, width in GAPS.items() if after + width < limit}
    power = len(str(limit)) - 1
    if limit != 10**power or power not in PRIMES:
        return []
    below = f"below {limit:,}"
    widest, published = (max(known.items(), default=(0, 0)) for known in (gaps, expected_gaps))
    rows = [
        (f"primes {below}", found.get("primes"), PRIMES[power], "https://oeis.org/A006880"),
        (f"twin primes {below}", found.get("twins"), TWINS[power], "https://oeis.org/A007508"),
        (f"record gaps {below}", len(gaps), len(expected_gaps), "https://oeis.org/A005250"),
        (f"widest gap {below}", f"{widest[1]} after {widest[0]}", f"{published[1]} after {published[0]}", "https://oeis.org/A002386"),
    ]  # fmt: skip
    return [
        {
            "what": what,
            "computed": computed,
            "published": known,
            "source": source,
            "equal": computed == known and (not what.startswith("record") or gaps == expected_gaps),
        }
        for what, computed, known, source in rows
    ]


# --- small things ---------------------------------------------------------------------------------------


def whole(text: str) -> int:
    """A whole number as people write large ones: 1e13 or 5_000."""
    number = Decimal(text)
    if number != number.to_integral_value() or number <= 0:
        raise argparse.ArgumentTypeError(f"{text} is not a positive whole number")
    return int(number)


def write_json(file: Path, value: object) -> None:
    """Completely or not at all: others read these files while they are being written."""
    partial = file.with_name(f"{file.name}.partial")
    partial.write_text(json.dumps(value, indent=1), encoding="utf-8")
    partial.replace(file)


def graph_of(limit: int, piece: int) -> Graph:
    """The computation for all numbers below ``limit``. Two limits with the same piece share the tasks they have in common."""
    return load_graph(
        example_path(GRAPH), {"limit": str(limit), "segments": str(limit // piece), "fan_in": str(FAN_IN)}
    )


def about_this_computer() -> dict[str, Any]:
    """Only what nobody could be identified by."""
    processor = platform.processor() or platform.machine()
    with contextlib.suppress(OSError, subprocess.SubprocessError, IndexError):
        if sys.platform == "darwin":
            asked = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, check=False, text=True
            )
            processor = asked.stdout.strip() or processor
        elif sys.platform == "linux":
            lines = Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines()
            named = (line.split(":")[1].strip() for line in lines if line.startswith("model name"))
            processor = next(named, processor)
    return {"platform": platform_name(), "system": platform.platform(), "processor": processor, "cores": usable_cores()}


class Story:
    """What happened, in sentences, and what went wrong. Both are part of the result."""

    def __init__(self) -> None:
        self._began = time.monotonic()
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []
        self.trouble: list[str] = []

    @property
    def seconds(self) -> float:
        return time.monotonic() - self._began

    def tell(self, text: str) -> None:
        with self._lock:
            self.events.append({"seconds": round(self.seconds, 1), "text": text})
            print(f"{self.seconds:7.1f} s  {text}", flush=True)

    def complain(self, text: str) -> None:
        """Something that should not have happened. The same complaint is heard once."""
        if text not in self.trouble:
            self.trouble.append(text)
            self.tell(f"TROUBLE: {text}")


class Failed(Exception):
    """The test cannot go on."""


# --- the way in from outside ----------------------------------------------------------------------------


def tunnel_program(directory: Path) -> Path:
    """Download the tunnel's program, unless it is there already. Anything but the expected file is refused."""
    name, sha256 = TUNNEL_FILES.get(platform_name(), ("", ""))
    if not name:
        raise Failed(f"there is no tunnel for {platform_name()}")
    file = directory / name
    if not file.exists():
        url = f"https://github.com/cloudflare/cloudflared/releases/download/{TUNNEL_VERSION}/{name}"
        data = httpx.get(url, follow_redirects=True, timeout=120).raise_for_status().content
        if hashlib.sha256(data).hexdigest() != sha256:
            raise Failed(f"{url} is not the file it used to be")
        file.write_bytes(data)
        file.chmod(0o755)
    return file


def is_in_the_dns(host: str) -> bool:
    """Whether the name of a new tunnel is known by now.

    Asked over the web on purpose. The resolver of this computer, or of a volunteer's, would remember for many minutes that
    the name does not exist if it were asked too early.
    """
    answer = httpx.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": host, "type": "A"},
        headers={"Accept": "application/dns-json"},
        timeout=10,
    )
    return bool(answer.raise_for_status().json().get("Answer"))


class Tunnel:
    """One public address for the hub."""

    def __init__(self, program: Path, port: int, log: Path) -> None:
        self._log = log
        self.url = ""
        with log.open("wb") as output:
            command = [str(program), "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"]
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def wait(self, seconds: float) -> bool:
        """Until it has an address that everybody can find, or has failed."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and self.process.poll() is None:
            text = self._log.read_text(encoding="utf-8", errors="replace")
            # The program also mentions an address of its maker when it is refused a tunnel, so wait for the connection.
            found = TUNNEL_ADDRESS.search(text) if "Registered tunnel connection" in text else None
            with contextlib.suppress(httpx.HTTPError):
                if found and is_in_the_dns(found[0].removeprefix("https://")):
                    self.url = found[0]
                    return True
            time.sleep(1)
        return False

    def stop(self) -> None:
        self.process.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(10)
        self.process.kill()


def open_tunnels(count: int, port: int, directory: Path, story: Story) -> list[Tunnel]:
    """As many as wanted, or as many as there are to be had after some attempts, but at least one."""
    if count == 0:
        return []
    program, tunnels = tunnel_program(directory), []
    for attempt in range(1, 4 * count + 1):
        tunnel = Tunnel(program, port, directory / f"tunnel-{attempt}.log")
        if tunnel.wait(90):
            story.tell(f"The hub can be reached at {tunnel.url}")
            tunnels.append(tunnel)
            if len(tunnels) == count:
                return tunnels
        else:
            tunnel.stop()
            story.complain(f"attempt {attempt} to open a tunnel failed")
            time.sleep(min(10 * attempt, 30))
    if not tunnels:
        raise Failed("no tunnel could be opened")
    return tunnels


# --- what the hub's computer writes down ----------------------------------------------------------------


@dataclass
class Person:
    """A volunteer as the hub sees them."""

    id: str
    name: str
    platform: str
    status: str
    accepted: int
    rejected: int
    seen_at: float
    joined_at: float
    busy: int = 0  # cores that are computing for this hub right now

    @property
    def is_liar(self) -> bool:
        return self.name.startswith(LIAR)

    def is_present(self, now: float) -> bool:
        return self.status == "active" and now - self.seen_at < PRESENT_SECONDS


class Recorder(threading.Thread):
    """Looks at the hub's database once a second, without ever writing to it, and keeps what it sees."""

    def __init__(self, database: Path, server: Callable[[], int], story: Story, timeline: Path) -> None:
        super().__init__(name="recorder", daemon=True)
        self._database, self._server, self._story, self._timeline = database, server, story, timeline
        self._over = threading.Event()
        self._busy_before: dict[str, int] = {}
        self._away: set[str] = set()
        self.people: dict[str, Person] = {}
        self.samples: list[dict[str, Any]] = []
        self.expired: set[str] = set()  # leases that ran out, because somebody disappeared or lost the network
        self.latest: dict[str, Any] = {}

    def finish(self) -> None:
        self._over.set()
        self.join(30)
        self.save()

    def run(self) -> None:
        began = time.monotonic()
        for second in range(10**9):
            if self._over.wait(max(0.0, began + second - time.monotonic())):
                return
            if time.monotonic() > began + second + 1:
                continue  # this computer was busy; a second without an entry is better than a wrong time
            try:
                self._look()
            except sqlite3.Error as exc:
                self._story.complain(f"could not read the hub's database: {exc}")
            if second % 60 == 59:
                self.save()

    def _look(self) -> None:
        address = f"{self._database.resolve().as_uri()}?mode=ro"
        with contextlib.closing(sqlite3.connect(address, uri=True, timeout=5)) as db:
            busy = dict(db.execute("SELECT worker, count(*) FROM leases WHERE state = 'active' GROUP BY worker"))
            columns = "id, name, platform, status, accepted, rejected, seen_at, created_at"
            people = [Person(*row, busy=busy.get(row[0], 0)) for row in db.execute(f"SELECT {columns} FROM workers")]
            self.expired |= {row[0] for row in db.execute("SELECT id FROM leases WHERE lapsed")}
            jobs = dict(db.execute("SELECT state, count(*) FROM jobs GROUP BY state"))

            def count(query: str) -> int:
                return int(db.execute(query).fetchone()[0])

            sample = {
                "seconds": round(self._story.seconds, 1),
                "results_accepted": sum(person.accepted for person in people),
                "results_rejected": sum(person.rejected for person in people),
                "tasks_done": jobs.get("accepted", 0),
                "tasks_open": jobs.get("open", 0),
                "tasks_checked_by_the_hub": jobs.get("review", 0),
                "audits_waiting": count("SELECT count(*) FROM audits"),
                "audits_done": count("SELECT count(*) FROM jobs WHERE audited"),
                "retractions": count("SELECT count(*) FROM log WHERE kind = 'retract'"),
                "log_entries": count("SELECT count(*) FROM log"),
                "leases_expired": len(self.expired),
            }
        now = time.time()
        present = [person for person in people if person.is_present(now)]
        sample["volunteers"] = dict(Counter(person.platform for person in present))
        sample["cores"] = dict(Counter(dict.fromkeys(sample["volunteers"], 0)))
        for person in people:
            if person.busy:
                sample["cores"][person.platform] = sample["cores"].get(person.platform, 0) + person.busy
        sample["liars_suspended"] = sum(person.is_liar and person.status != "active" for person in people)
        sample |= _resources(self._server())
        self._tell_the_news(people, now)
        self.people = {person.id: person for person in people}
        self.samples.append(sample)
        self.latest = sample

    def _tell_the_news(self, people: Sequence[Person], now: float) -> None:
        for person in people:
            before = self.people.get(person.id)
            if before is None:
                self._story.tell(f"{person.name} has joined, on {person.platform}.")
            elif before.status == "active" and person.status != "active":
                self._story.tell(f"{person.name} is suspended after {person.rejected} wrong results.")
            elif person.status == "active" and not person.is_present(now) and person.id not in self._away:
                self._away.add(person.id)
                if self._busy_before.get(person.id):
                    self._story.tell(f"{person.name} has disappeared in the middle of the work.")
            elif person.is_present(now) and person.id in self._away:
                self._away.discard(person.id)
                self._story.tell(f"{person.name} is back.")
            if person.busy:
                self._busy_before[person.id] = person.busy
            elif person.is_present(now):
                self._busy_before.pop(person.id, None)

    def save(self) -> None:
        """As columns, because that is what whoever draws them wants, and much smaller."""
        platforms = sorted({name for sample in self.samples for name in (*sample["volunteers"], *sample["cores"])})
        single = [name for name in self.samples[0] if name not in ("volunteers", "cores")] if self.samples else []
        columns: dict[str, Any] = {name: [sample.get(name) for sample in self.samples] for name in single}
        for name in ("volunteers", "cores"):
            columns[name] = {kind: [sample[name].get(kind, 0) for sample in self.samples] for kind in platforms}
        write_json(self._timeline, {"columns": columns, "events": self._story.events})


def _resources(pid: int) -> dict[str, Any]:
    """Processor time and memory of the hub's server, without what it lets sandboxes compute. Only Linux says."""
    try:
        numbers = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rpartition(")")[2].split()
    except (OSError, ValueError):
        return {"server_processor_seconds": None, "server_memory_bytes": None}
    spent = (int(numbers[11]) + int(numbers[12])) / os.sysconf("SC_CLK_TCK")
    return {"server_processor_seconds": spent, "server_memory_bytes": int(numbers[21]) * os.sysconf("SC_PAGE_SIZE")}


# --- the hub's computer ---------------------------------------------------------------------------------


class Stage:
    """Everything that happens on the hub's computer, from an empty directory to the evidence."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.story = Story()
        self.began_at = time.time()
        self.root: Path = args.directory.resolve()
        self.hub_directory = self.root / "hub"
        self.results = self.root / "results"
        self.results.mkdir(parents=True, exist_ok=True)
        os.environ["CSCI_HOME"] = str(self.root / "scientist")
        os.environ["CSCI_CACHE_DIR"] = str(self.root / "cache")
        self.port = args.port or free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.server: subprocess.Popen[bytes] | None = None
        self.tunnels: list[Tunnel] = []
        self.key = ""
        self.runs: dict[str, tuple[int, str]] = {}  # limit and title of everything submitted, by the id of the run
        self.main: list[str] = []
        self.computed_at: dict[str, float] = {}
        self._closing = False
        self.recorder = Recorder(
            self.hub_directory / "hub.db",
            lambda: self.server.pid if self.server else 0,
            self.story,
            self.results / "timeline.json",
        )

    # --- opening ---------------------------------------------------------------------------------------

    def open(self) -> None:
        args = self.args
        self._run("hub", "init", self.hub_directory, "--name", args.name, "--trusted-proxy", "127.0.0.1")
        settings = self.hub_directory / "hub.toml"
        # Ten volunteers with a good record who are overruled within a day stop a hub. Here, that many liars are expected.
        changes = {"referee_cores": args.referee_cores, "referee_memory_bytes": 2**30}
        settings.write_text(changed_settings(settings.read_text(encoding="utf-8"), changes), encoding="utf-8")
        self._serve()
        self.client = HubClient(self.url, KnownHubs(self.root / "scientist" / "known_hubs.json"), self._scientist())
        wait_for(lambda: self._answers(self.url), 60, "the hub to answer")
        self.key = self.client.hub
        self.story.tell(f"The hub is open. Its key is {self.key}")
        self.recorder.start()
        # Before anybody can come, so that nobody finds an empty hub and goes home again.
        self.practise(1)
        self.tunnels = open_tunnels(args.tunnels, self.port, self.root, self.story)
        urls = [tunnel.url for tunnel in self.tunnels] or [self.url]
        for url in urls:
            wait_for(lambda url=url: self._answers(url), 120, f"an answer at {url}")
        titles = [graph_of(limit, args.piece).manifest().title for limit in args.limits]
        write_json(self.root / "address.json", {"hub": self.key, "urls": urls, "computations": titles})
        self.story.tell("Volunteers may come.")

    @staticmethod
    def _scientist() -> Identity:
        from csci.paths import identity_file  # noqa: PLC0415 - depends on the environment set above

        return Identity.load_or_create(identity_file())

    def _run(self, *command: object) -> str:
        """A command of csci, as somebody would type it."""
        done = subprocess.run(
            [*CSCI, *map(str, command)], capture_output=True, check=False, text=True, encoding="utf-8"
        )
        if done.returncode:
            raise Failed(f"csci {command[0]} {command[1]} failed: {done.stderr[-2000:]}")
        return done.stdout

    def _serve(self) -> None:
        with (self.results / "hub.log").open("ab") as log:
            command = [*CSCI, "hub", "serve", str(self.hub_directory), "--port", str(self.port)]
            self.server = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    def _answers(self, url: str) -> bool:
        """Whether this hub, and nobody else, answers there."""
        try:
            with contextlib.closing(HubClient(url, KnownHubs(self.root / "reachable.json"))) as client:
                return client.info().hub == (self.key or client.hub)
        except (HubUnreachable, HubRefused):
            return False

    def submit(self, limit: int, piece: int) -> str:
        from csci.cli.computations import submit_graph  # noqa: PLC0415 - volunteers do not need it

        graph = graph_of(limit, piece)
        manifest = graph.manifest()
        run = submit_graph(self.client, graph)
        self.runs[run] = limit, manifest.title
        self.story.tell(f"Submitted {run}: {manifest.title}, {len(manifest.nodes):,} tasks.")
        return run

    def practise(self, rounds: int) -> None:
        """Small tasks. Volunteers tell computations apart by their titles, so none may have a limit that was announced."""
        limit = rounds * self.args.warm_up
        self.submit(limit + self.args.warm_up_piece * (limit in self.args.limits), self.args.warm_up_piece)

    # --- watching --------------------------------------------------------------------------------------

    def look_after_the_hub(self) -> None:
        """Start the server again if it has ended. Volunteers bear that. Without any tunnel left, it is over."""
        assert self.server is not None
        if self.server.poll() is not None and not self._closing:
            self.story.complain(f"the hub's server ended with status {self.server.returncode} and was started again")
            self._serve()
        for tunnel in self.tunnels:
            if tunnel.process.poll() is not None:
                self.story.complain(f"the tunnel {tunnel.url} has ended")
        if self.tunnels and all(tunnel.process.poll() is not None for tunnel in self.tunnels):
            raise Failed("all tunnels have ended")

    def state(self, run: str) -> tuple[str, int, int]:
        """State, tasks done and tasks altogether of a run."""
        try:
            about = next(item for item in self.client.get_json("/v1/runs")["runs"] if item["id"] == run)
        except (HubUnreachable, HubRefused, StopIteration) as exc:
            self.story.complain(f"the hub did not say how a computation is doing: {exc}")
            return "unknown", 0, 1
        return about["state"], about["done"], about["tasks"]

    def gather(self) -> None:
        """Give everybody small tasks until all are there, so that they have a record when it gets serious.

        Each round extends the one before. It is submitted before that one has ended, so that nobody stands idle.
        """
        args, rounds = self.args, 1
        deadline = time.monotonic() + args.patience
        while True:
            self.look_after_the_hub()
            state, done, total = self.state(next(reversed(self.runs)))
            if done >= 0.85 * total or state in OVER:
                missing = args.expect - len(self.recorder.people)
                if missing <= 0 or time.monotonic() > deadline:
                    break
                rounds += 1
                self.practise(rounds)
            time.sleep(0.5)
        if missing > 0:
            self.story.complain(f"{missing} of {args.expect} volunteers had not come after {args.patience:.0f} seconds")

    def compute(self) -> None:
        """The computation itself. Smaller limits come first, and their tasks are part of the larger ones."""
        self.main = [self.submit(limit, self.args.piece) for limit in self.args.limits]
        deadline, waiting = time.monotonic() + self.args.minutes * 60, list(self.main)
        told = 0.0
        while waiting:
            self.look_after_the_hub()
            for run in list(waiting):
                state, done, total = self.state(run)
                if state in OVER:
                    waiting.remove(run)
                    self.computed_at[run] = self.story.seconds
                    self.story.tell(f"{run} {state}: {done:,} of {total:,} tasks.")
                elif time.monotonic() > told + 30:
                    told = time.monotonic()
                    self._tell_progress(run, done, total)
            if waiting and time.monotonic() > deadline:
                self.story.complain(f"{' and '.join(waiting)} had not ended after {self.args.minutes:g} minutes")
                for run in waiting:
                    with contextlib.suppress(HubUnreachable, HubRefused):
                        self.client.post(f"/v1/runs/{run}/cancel")
                return
            time.sleep(0.5)

    def _tell_progress(self, run: str, done: int, total: int) -> None:
        now = self.recorder.latest
        if now:
            self.story.tell(
                f"{run}: {done:,} of {total:,} tasks done, {sum(now['cores'].values())} cores of "
                f"{sum(now['volunteers'].values())} volunteers at work, {now['tasks_checked_by_the_hub']} tasks with the hub, "
                f"{now['audits_waiting']} audits waiting."
            )

    def audit(self) -> None:
        """Let the hub finish the checks that it has drawn. Volunteers are no longer needed for that."""
        deadline = time.monotonic() + self.args.audit_minutes * 60
        while (now := self.recorder.latest) and (now["audits_waiting"] or now["tasks_checked_by_the_hub"]):
            self.look_after_the_hub()
            if time.monotonic() > deadline:
                self.story.complain(f"{now['audits_waiting']} audits were still waiting when the hub was closed")
                return
            time.sleep(1)
        self.story.tell("The hub has finished all the audits that it had drawn.")

    # --- the evidence ----------------------------------------------------------------------------------

    def outcome(self, run: str) -> dict[str, Any]:
        """What came out of one computation, next to what is published, and the file that proves it."""
        limit, title = self.runs[run]
        about = self.client.get_json(f"/v1/runs/{run}")
        result: dict[str, Any] = {
            "run": run,
            "title": title,
            "limit": limit,
            "state": about["state"],
            "detail": about["detail"],
            "tasks": about["tasks"],
            "done": about["done"],
            "submitted_at": about["created_at"],
            "finished_at": about["finished_at"],
            "evidence": about["evidence"],
            "known_before": about["known_before"],
            "values": [],
        }
        if about["state"] != "succeeded":
            self.story.complain(f"{run} {about['state']}: {about['detail'] or 'without an explanation'}")
            return result
        digest = next(item["outputs"]["stdout"]["digest"] for item in about["results"] if item["node"] == "total")
        printed = download(self.url, digest)
        (self.results / f"{run}.txt").write_bytes(printed)
        result["values"] = compared(limit, printed.decode("utf-8"))
        for value in result["values"]:
            word = "as published" if value["equal"] else f"but {value['published']} is published"
            self.story.tell(f"{value['what']}: {value['computed']}, {word}.")
            if not value["equal"]:
                self.story.complain(f"{value['what']} differs from the published value")
        return result

    def evidence(self, run: str, replay: int) -> dict[str, Any]:
        """Export a computation, and check the file like a stranger."""
        file = self.results / f"{run}.zip"
        self._run("export", run, "-o", file, "--hub", self.url)
        about = {
            "file": file.name,
            "bytes": file.stat().st_size,
            "sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
        }
        self.story.tell(f"The evidence for {run} is one file of {about['bytes'] / 1e6:.1f} MB.")
        return {**about, **verified(file, self.key, replay, self.story)}

    def record_the_dashboard(self) -> None:
        site = self.root / "site"
        command = [sys.executable, str(ROOT / "tools" / "record_dashboard.py"), self.url, str(site)]
        done = subprocess.run(command, capture_output=True, check=False, text=True, encoding="utf-8")
        if done.returncode:
            self.story.complain(f"the dashboard could not be recorded: {done.stderr[-500:]}")
            return
        shutil.make_archive(str(self.results / "dashboard"), "zip", site)

    def summary(self, computations: list[dict[str, Any]]) -> dict[str, Any]:
        people, samples = list(self.recorder.people.values()), self.recorder.samples
        liars = [person for person in people if person.is_liar]
        last = samples[-1] if samples else {}
        caught = [person for person in liars if person.status != "active"]
        for person in liars:
            if person.status == "active" and person.rejected:
                self.story.complain(
                    f"{person.name} told only {person.rejected} lies that were found, and is still a member"
                )
        database = sum(file.stat().st_size for file in self.hub_directory.glob("hub.db*"))
        equal = [value["equal"] for about in computations for value in about["values"]]
        files = [about["file"] for about in computations if "file" in about]
        good = all(
            (
                len(computations) == len(self.args.limits),
                all(about["state"] == "succeeded" for about in computations),
                all(equal),
                all(about["file"]["verdict"] in ("consistent", "proven") for about in computations if "file" in about),
                len(files) == len(computations),
                last.get("retractions", 0) == 0,
            )
        )
        peak = max((sum(sample["cores"].values()) for sample in samples), default=0)
        return {
            "ok": good,
            "began_at": int(self.began_at),
            "ended_at": int(time.time()),
            "csci": __version__,
            "commit": os.environ.get("GITHUB_SHA", ""),
            "hub": {"key": self.key, "computer": about_this_computer(), "referee_cores": self.args.referee_cores},
            "computations": computations,
            "volunteers": {
                "joined": len(people),
                "by_platform": dict(Counter(person.platform for person in people)),
                "most_cores_at_work": peak,
                "most_cores_by_platform": {
                    name: max(sample["cores"].get(name, 0) for sample in samples)
                    for name in sorted({name for sample in samples for name in sample["cores"]})
                },
                "core_hours": round(sum(sum(sample["cores"].values()) for sample in samples) / 3600, 2),
            },
            "results": {
                "accepted": sum(person.accepted for person in people),
                "rejected": sum(person.rejected for person in people),
                "from_liars_accepted": sum(person.accepted for person in liars),
                "from_liars_rejected": sum(person.rejected for person in liars),
                "from_others_rejected": sum(person.rejected for person in people if not person.is_liar),
            },
            "liars": {"joined": len(liars), "suspended": len(caught)},
            "disappeared": {"leases_expired": len(self.recorder.expired)},
            "audits": {
                "done": last.get("audits_done"),
                "waiting": last.get("audits_waiting"),
                "retractions": last.get("retractions"),
            },
            "server": {
                "processor_seconds": last.get("server_processor_seconds"),
                "most_memory_bytes": max((sample["server_memory_bytes"] or 0 for sample in samples), default=0),
                "database_bytes": database,
                "log_entries": last.get("log_entries"),
            },
            "trouble": self.story.trouble,
        }

    def close(self) -> None:
        self._closing = True
        for tunnel in self.tunnels:
            tunnel.stop()
        if self.server is not None and self.server.poll() is None:
            self.server.send_signal(signal.SIGTERM)
            try:
                status = self.server.wait(60)
            except subprocess.TimeoutExpired:
                self.server.kill()
                status = None
            if status not in (0, 130, -signal.SIGTERM):
                self.story.complain(f"the hub's server did not end properly (status {status})")


def perform(args: argparse.Namespace) -> int:
    """The whole test, as seen from the hub's computer. Whatever goes wrong, there is a summary that says so."""
    stage = Stage(args)
    computations: list[dict[str, Any]] = []
    try:
        try:
            stage.open()
            stage.gather()
            stage.compute()
            stage.audit()
            for run in stage.main:
                computations.append(stage.outcome(run))
                if computations[-1]["state"] == "succeeded":
                    computations[-1]["file"] = stage.evidence(run, args.replay)
            stage.record_the_dashboard()
        except Failed as exc:
            stage.story.complain(str(exc))
        except Exception as exc:
            stage.story.complain(f"{type(exc).__name__}: {exc}")
            raise
    finally:
        stage.recorder.finish()
        stage.close()
        summary = stage.summary(computations)
        write_json(stage.results / "summary.json", summary)
        people = [vars(person) | {"busy": None} for person in stage.recorder.people.values()]
        write_json(stage.results / "volunteers.json", people)
        stage.story.tell("Everything is as it should be." if summary["ok"] else "Not everything is as it should be.")
        (stage.root / "status").write_text("0" if summary["ok"] else "1", encoding="ascii")
    return 0 if summary["ok"] else 1


def download(url: str, digest: str) -> bytes:
    """A public file of the hub, checked against its name."""
    data = httpx.get(f"{url}/v1/blobs/{digest}", timeout=60).raise_for_status().content
    if digest_bytes(data) != digest:
        raise Failed(f"{digest} arrived damaged")
    return data


def verified(file: Path, key: str, replay: int, story: Story) -> dict[str, Any]:
    """`csci verify`, with a sample of the tasks executed once more."""
    command = [*CSCI, "verify", str(file), "--hub-key", key, "--replay", str(replay), "--json"]
    done = subprocess.run(command, capture_output=True, check=False, text=True, encoding="utf-8")
    try:
        report = json.loads(done.stdout)
    except ValueError:
        story.complain(f"csci verify failed: {done.stderr[-500:]}")
        return {"verdict": "unknown", "levels": {}}
    levels = dict(Counter(report["levels"].values()))
    story.tell(f"csci verify {file.name}: {report['summary'].splitlines()[0]}")
    if report["verdict"] not in ("consistent", "proven"):
        story.complain(f"csci verify says about {file.name}: {'; '.join(report['problems'][:5])}")
    return {
        "verdict": report["verdict"],
        "levels": levels,
        "disputed": report["disputed"],
        "summary": report["summary"],
    }


def changed_settings(text: str, changes: Mapping[str, object]) -> str:
    """The text of hub.toml with other values. Each setting has to be in it, or its name has changed."""
    for name, value in changes.items():
        text, count = re.subn(rf"^{name} = .*$", f"{name} = {json.dumps(value)}", text, flags=re.MULTILINE)
        if count != 1:
            raise Failed(f"hub.toml has {count} settings called {name}")
    return text


def free_port() -> int:
    with socket.socket() as found:
        found.bind(("127.0.0.1", 0))
        return int(found.getsockname()[1])


def wait_for(condition: Callable[[], bool], seconds: float, what: str) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise Failed(f"waited {seconds:.0f} seconds in vain for {what}")
        time.sleep(0.5)


# --- a volunteer's computer -----------------------------------------------------------------------------


class Mallory(Agent):
    """The ordinary harness, except that it lies.

    Its first results are honest, to earn a good record. After that, it changes a number a little in every second one, and
    signs that. It does the computing, so that the number of executed instructions is right, which nobody could guess.
    """

    _results = 0

    def outcome_to_report(self, grant: LeaseGrant, result: SandboxResult) -> Outcome:
        self._results += 1
        honest_at_first = int(os.environ.get("MALLORY_HONEST_AT_FIRST", HONEST_AT_FIRST))
        if self._results <= honest_at_first or self._results % 2:
            return super().outcome_to_report(grant, result)
        outputs = result.execution.outputs  # the very bytes that are uploaded next
        outputs["stdout"] = plausible_lie(outputs["stdout"], random.Random(self._identity.id + grant.unit.key))  # noqa: S311
        digests = {name: digest_bytes(data) for name, data in outputs.items()}
        outcome = result.execution.outcome.model_copy(update={"outputs": digests})
        print(f"LIE about {grant.unit.key}", flush=True)
        return super().outcome_to_report(grant, replace(result, execution=replace(result.execution, outcome=outcome)))


def plausible_lie(summary: bytes, chance: random.Random) -> bytes:
    """A summary of primes in which one count is wrong by less than a thousandth, and never by nothing."""

    def other(line: re.Match[bytes]) -> bytes:
        count = int(line[2])
        most = max(count // 1000, 1)
        return b"%s %d\n" % (line[1], count + chance.choice((-1, 1)) * chance.randint(1, most))

    return re.sub(rb"^(%s) (\d+)\n" % chance.choice((b"primes", b"twins")), other, summary, count=1, flags=re.MULTILINE)


def harness(arguments: list[str]) -> int:
    """`csci work` with a difference: as Mallory, or in a rehearsal as if this were a computer somewhere else."""
    from csci.cli import main, volunteer  # noqa: PLC0415 - only the process that is told to is changed

    if os.environ.get("SCALE_TEST_LIAR"):
        volunteer.Agent = Mallory  # type: ignore[misc]
    if network := os.environ.get("SCALE_TEST_NETWORK"):
        usual = httpx.Client
        # The hub of a rehearsal believes this, because it expects a tunnel on its own computer, as in the real test.
        elsewhere = {"X-Forwarded-For": network}
        httpx.Client = lambda **how: usual(**{**how, "headers": {**how.get("headers", {}), **elsewhere}})  # type: ignore
    return main(arguments)


@dataclass
class Member:
    """One volunteer on this computer: a `csci work` with a key of its own."""

    name: str
    role: str  # honest, liar or vanishing
    cores: int
    home: Path
    started: int = 0
    process: subprocess.Popen[bytes] | None = None
    address: int = 0  # which of the hub's addresses it uses
    offline_since: float | None = None
    counts: Counter[str] = field(default_factory=Counter)
    _read: int = 0

    def start(self, address: Mapping[str, Any]) -> None:
        url = address["urls"][self.address % len(address["urls"])]
        (self.home / "key").mkdir(parents=True, exist_ok=True)
        # The address came through a channel that can be trusted more than whoever answers first.
        known = KnownHubs(self.home / "key" / "known_hubs.json")
        if known.get(url) is None:
            known.pin(url, address["hub"])
        arguments = ["work", url, "--name", self.name, "--cores", str(self.cores), "--until-idle", "--wasm-only"]
        arguments += ["--memory", f"{self.cores * MEMORY_PER_CORE}MiB", "--allow-http"]
        special = self.role == "liar" or "SCALE_TEST_NETWORK" in os.environ
        program = (sys.executable, str(Path(__file__).resolve()), "harness", "--") if special else CSCI
        surroundings = {
            **os.environ,
            "SCALE_TEST_LIAR": "yes" if self.role == "liar" else "",
            "CSCI_HOME": str(self.home / "key"),
            "CSCI_CACHE_DIR": str(self.home / "cache"),
            "PYTHONUNBUFFERED": "1",  # so that the lines arrive when they are written
        }
        with self._log.open("ab") as log:
            self.process = subprocess.Popen(
                [*program, *arguments], env=surroundings, stdin=subprocess.DEVNULL, stdout=log, stderr=log
            )
        self.started += 1
        self.offline_since = None

    @property
    def _log(self) -> Path:
        return self.home.parent / f"{self.name}.log"

    def listen(self) -> None:
        """Read what the harness has said since the last time."""
        if not self._log.exists():
            return
        with self._log.open("rb") as log:
            log.seek(self._read)
            new = log.read()
        new = new[: new.rfind(b"\n") + 1]
        self._read += len(new)
        for line in new.decode("utf-8", errors="replace").splitlines():
            for kind in ("started", "handed in", "not needed", "not finished", "interrupted", "continuing"):
                if re.match(rf"\d\d:\d\d:\d\d  {kind}", line):
                    self.counts[kind] += 1
                    if kind == "interrupted":
                        self.offline_since = time.monotonic()
                    elif kind in ("continuing", "handed in"):
                        self.offline_since = None
            self.counts["lies"] += line.startswith("LIE about ")
            self.counts["suspended"] += "this volunteer is suspended" in line

    def last_words(self) -> str:
        return printable(self._log.read_text(encoding="utf-8", errors="replace")[-300:].strip())

    def identity(self) -> str:
        try:
            return Identity.load(self.home / "key" / "identity.pem").id
        except (OSError, ValueError):
            return ""


def crew(name: str, cores: int, home: Path, *, liar: bool, vanishing: bool) -> list[Member]:
    """Who volunteers on this computer. Whoever misbehaves gets one core, and somebody honest the others."""
    members = []
    if liar and cores > 1:
        members.append(Member(f"{LIAR}-{name}", "liar", 1, home / f"{LIAR}-{name}"))
    if vanishing and cores - len(members) > 1:
        members.append(Member(f"laptop-{name}", "vanishing", 1, home / f"laptop-{name}"))
    return [Member(name, "honest", cores - len(members), home / name), *members]


def computations(address: Mapping[str, Any], home: Path) -> dict[str, str] | None:
    """The state of the announced computations by title, or None if the hub cannot be reached at any address."""
    for url in address["urls"]:
        known = KnownHubs(home / "driver.json")
        if known.get(url) is None:
            known.pin(url, address["hub"])
        with contextlib.closing(HubClient(url, known)) as client, contextlib.suppress(HubUnreachable, HubRefused):
            runs = client.get_json("/v1/runs")["runs"]
            return {run["title"]: run["state"] for run in runs if run["title"] in address["computations"]}
    return None


def volunteer(args: argparse.Namespace) -> int:
    """Everything that one volunteer's computer does."""
    story, home = Story(), args.directory.resolve()
    home.mkdir(parents=True, exist_ok=True)
    address = find_address(args, story)
    story.tell(f"The hub is at {' and '.join(address['urls'])}")
    members = crew(args.name, args.cores or usable_cores(), home, liar=args.liar, vanishing=args.vanishing)
    chance = random.Random()  # noqa: S311
    for number, member in enumerate(members):
        member.address = args.number + number  # so that they spread over the addresses
        member.start(address)
        story.tell(f"{member.name} works with {member.cores} cores.")
    vanish_at = come_back_at = None
    asked, unreachable_since, over = 0.0, None, False
    deadline = time.monotonic() + args.minutes * 60
    while not over or any(member.process and member.process.poll() is None for member in members):
        time.sleep(0.5)
        now = time.monotonic()
        if now > deadline:
            story.complain(f"still not over after {args.minutes:g} minutes")
            break
        if now - asked > 15:
            asked = now
            states = computations(address, home)
            if states is None:
                unreachable_since = unreachable_since or now
                if now - unreachable_since > args.goodbye_seconds:
                    story.tell("The hub has been gone for a while, so this is the end.")
                    break
            else:
                unreachable_since = None
                if states and vanish_at is None:
                    vanish_at = now + chance.uniform(*args.vanish_after)
                if len(states) == len(address["computations"]) and OVER.issuperset(states.values()) and not over:
                    over, deadline = True, min(deadline, now + 120)  # they still have to hear of it themselves
                    story.tell("The computation is over.")
        for member in members:
            member.listen()
            assert member.process is not None
            status = member.process.poll()
            if member.role == "vanishing" and vanish_at is not None and now > vanish_at and not over:
                if come_back_at is None:
                    member.process.kill()  # without a word, like a laptop whose battery is empty
                    come_back_at = now + args.away_seconds
                    story.tell(f"{member.name} disappears without a word.")
                elif now > come_back_at:
                    vanish_at = float("inf")
                    member.start(address)
                    story.tell(f"{member.name} is back.")
                continue
            if status is None:
                if member.offline_since and now - member.offline_since > 90 and len(address["urls"]) > 1 and not over:
                    story.complain(f"{member.name} could not reach the hub for 90 seconds and tries another address")
                    member.process.terminate()
                    member.process.wait()
                    member.address += 1
                    member.start(address)
            elif not over and not member.counts["suspended"]:
                if status:
                    story.complain(f"{member.name} ended with status {status}: {member.last_words()}")
                if member.started > 20:
                    raise Failed(f"{member.name} does not stay")
                time.sleep(2)
                member.start(address)
    return _report(args, members, story)


def _report(args: argparse.Namespace, members: Sequence[Member], story: Story) -> int:
    for member in members:
        assert member.process is not None
        if member.process.poll() is None:
            member.process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                member.process.wait(30)
            member.process.kill()
        member.listen()
        told = ", ".join(f"{count} {kind}" for kind, count in sorted(member.counts.items()) if count)
        story.tell(f"{member.name}: {told or 'nothing'}.")
    report = {
        "name": args.name,
        "computer": about_this_computer(),
        "members": [
            {
                "name": member.name,
                "id": member.identity(),
                "role": member.role,
                "cores": member.cores,
                "starts": member.started,
                **{kind.replace(" ", "_"): count for kind, count in member.counts.items()},
            }
            for member in members
        ],
        "trouble": story.trouble,
    }
    write_json(args.directory / f"volunteer-{args.name}.json", report)
    return 0


def find_address(args: argparse.Namespace, story: Story) -> dict[str, Any]:
    """From a file, or from the run of a workflow, whose first job publishes it as soon as the hub is open."""
    deadline = time.monotonic() + args.wait_minutes * 60
    while time.monotonic() < deadline:
        if args.address is not None:
            with contextlib.suppress(OSError, ValueError):
                return dict(json.loads(args.address.read_text(encoding="utf-8")))
            time.sleep(0.5)
            continue
        try:
            if found := _published_address():
                return found
        except (httpx.HTTPError, KeyError, ValueError, zipfile.BadZipFile) as exc:
            story.complain(printable(f"GitHub did not say where the hub is: {exc}"))
        time.sleep(random.uniform(8, 12))  # noqa: S311
    raise Failed("the hub's address was not published in time")


def _published_address() -> dict[str, Any] | None:
    """The file of the artifact whose name begins with "address", if the run of this workflow has one by now."""
    surroundings = os.environ
    api = f"{surroundings['GITHUB_API_URL']}/repos/{surroundings['GITHUB_REPOSITORY']}"
    headers = {"Authorization": f"Bearer {surroundings['GH_TOKEN']}", "Accept": "application/vnd.github+json"}
    # A client that forgets the token when GitHub sends it on to the storage, which is somebody else's.
    with httpx.Client(headers=headers, timeout=30, follow_redirects=True) as http:
        answer = http.get(f"{api}/actions/runs/{surroundings['GITHUB_RUN_ID']}/artifacts", params={"per_page": 100})
        for artifact in answer.raise_for_status().json()["artifacts"]:
            if artifact["name"].startswith("address"):
                archive = http.get(artifact["archive_download_url"]).raise_for_status().content
                with zipfile.ZipFile(io.BytesIO(archive)) as files:
                    return dict(json.loads(files.read("address.json")))
    return None


# --- afterwards -----------------------------------------------------------------------------------------


def report(args: argparse.Namespace) -> int:
    """Put together what the hub and the volunteers wrote down, and check the evidence on a computer that had no part in it."""
    story, results = Story(), args.directory.resolve()
    summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
    people = {person["id"]: person for person in json.loads((results / "volunteers.json").read_text(encoding="utf-8"))}
    machines = [
        json.loads(file.read_text(encoding="utf-8")) for file in sorted(args.machines.rglob("volunteer-*.json"))
    ]
    members = [member for machine in machines for member in machine["members"]]
    by_role: dict[str, list[dict[str, Any]]] = {}
    for member in members:
        record = people.get(member["id"])
        by_role.setdefault(member["role"], []).append(
            {**member, **({key: record[key] for key in ("status", "accepted", "rejected")} if record else {})}
        )
    liars = by_role.get("liar", [])
    summary["machines"] = {
        "reported": len(machines),
        "cores": sum(machine["computer"]["cores"] for machine in machines),
        "computers": [machine["computer"] | {"name": machine["name"]} for machine in machines],
        "trouble": {machine["name"]: machine["trouble"] for machine in machines if machine["trouble"]},
    }
    summary["roles"] = {
        role: {
            "volunteers": len(group),
            "handed_in": sum(member.get("handed_in", 0) for member in group),
            "accepted": sum(member.get("accepted", 0) for member in group),
            "rejected": sum(member.get("rejected", 0) for member in group),
            "suspended": sum(member.get("status") == "suspended" for member in group),
            "lies": sum(member.get("lies", 0) for member in group),
        }
        for role, group in sorted(by_role.items())
    }
    summary["liars"]["told"] = sum(member.get("lies", 0) for member in liars)
    checked = []
    for about in summary["computations"]:
        if "file" in about:
            found = verified(results / about["file"]["file"], summary["hub"]["key"], args.replay, story)
            checked.append({"run": about["run"], **found})
            summary["ok"] = summary["ok"] and found["verdict"] in ("consistent", "proven")
    summary["checked_elsewhere"] = {"computer": about_this_computer(), "files": checked}
    summary["trouble"] += story.trouble
    write_json(results / "summary.json", summary)
    print(in_words(summary))
    if page := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(page).open("a", encoding="utf-8") as target:
            target.write(in_words(summary))
    return 0 if summary["ok"] else 1


def in_words(summary: Mapping[str, Any]) -> str:
    """The summary as Markdown, for the page of the workflow's run."""
    lines = [f"# {'Everything is as it should be' if summary['ok'] else 'Not everything is as it should be'}", ""]
    for about in summary["computations"]:
        took = (about["finished_at"] or summary["ended_at"]) - about["submitted_at"]
        lines += [f"**{about['title']}**: {about['state']}, {about['tasks']:,} tasks in {took / 60:.1f} minutes", ""]
        if about["values"]:
            lines += ["| | computed | published | |", "|---|---:|---:|---|"]
            lines += [
                f"| {value['what']} | {value['computed']} | {value['published']} | {'equal' if value['equal'] else 'DIFFERENT'} |"
                for value in about["values"]
            ]
            lines.append("")
    people, results = summary["volunteers"], summary["results"]
    lines += [
        f"* {people['joined']} volunteers, at most {people['most_cores_at_work']} cores at work at the same time "
        f"({', '.join(f'{count} {name}' for name, count in people['most_cores_by_platform'].items())}), "
        f"{people['core_hours']} core hours",
        f"* {results['accepted']:,} results accepted, {results['rejected']:,} rejected, of which "
        f"{results['from_others_rejected']:,} came from volunteers who did not lie on purpose",
        f"* {summary['liars']['suspended']} of {summary['liars']['joined']} liars suspended",
        f"* {summary['disappeared']['leases_expired']} tasks whose volunteer disappeared, handed to others",
        f"* {summary['audits']['done']} results recomputed by the hub, {summary['audits']['retractions']} retracted",
    ]
    lines += [f"* TROUBLE: {text}" for text in summary["trouble"]] or ["* no trouble"]
    return "\n".join(lines) + "\n"


def follow(args: argparse.Namespace) -> int:
    """Show what the hub's computer tells until the test is over. Ends with its status."""
    log, status, place = args.directory / "test.log", args.directory / "status", 0
    while True:
        ended = status.exists() or not _is_running(args.pid)
        if log.exists():
            with log.open("rb") as lines:
                lines.seek(place)
                new = lines.read()
                place += len(new)
            sys.stdout.write(new.decode("utf-8", errors="replace"))
            sys.stdout.flush()
        if ended:
            return int(status.read_text(encoding="ascii")) if status.exists() else 1
        if args.until_open and (args.directory / "address.json").exists():
            return 0
        time.sleep(1)


def _is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


# --- a rehearsal ----------------------------------------------------------------------------------------


@contextlib.contextmanager
def _company(args: argparse.Namespace, machines: int) -> Iterator[list[subprocess.Popen[bytes]]]:
    """Volunteers' computers, all of them this one."""
    processes = []
    for number in range(machines):
        command = [
            sys.executable,
            str(Path(__file__).resolve()),
            "volunteer",
            str(args.directory / f"machine-{number}"),
        ]
        command += ["--address", str(args.directory / "address.json"), "--name", f"machine-{number}", "--cores", "2"]
        command += [
            "--number",
            str(number),
            "--vanish-after",
            "1",
            "3",
            "--away-seconds",
            "5",
            "--goodbye-seconds",
            "20",
        ]
        command += ["--liar"] if number == 0 else ["--vanishing"] if number == 1 else []
        surroundings = {**os.environ, "MALLORY_HONEST_AT_FIRST": "4", "SCALE_TEST_NETWORK": f"198.51.{number}.1"}
        processes.append(subprocess.Popen(command, env=surroundings, stdin=subprocess.DEVNULL))
    try:
        yield processes
        for process in processes:
            process.wait(180)
    finally:
        for process in processes:
            process.kill()


def rehearse(args: argparse.Namespace) -> int:
    """A hub and three computers with five volunteers, one of them a liar and one that disappears, all on this computer."""
    with _company(args, 3):
        status = perform(args)
    gathered = argparse.Namespace(directory=args.directory / "results", machines=args.directory, replay=3)
    return max(status, report(gathered))


# --- the command line -----------------------------------------------------------------------------------


def _hub_options(parser: argparse.ArgumentParser, **defaults: Any) -> None:
    given: dict[str, tuple[Callable[[str], Any], Any, str]] = {
        "piece": (whole, 5 * 10**9, "numbers that one task searches"),
        "warm-up": (whole, 10**11, "what volunteers search first, in rounds of this many numbers, until all are there"),
        "warm-up-piece": (whole, 2 * 10**8, "numbers that one of those tasks searches"),
        "expect": (int, 1, "volunteers to wait for"),
        "patience": (float, 300.0, "seconds to wait for them"),
        "minutes": (float, 60.0, "how long the computation may take"),
        "audit-minutes": (float, 45.0, "how long the hub may take afterwards for the audits that it has drawn"),
        "referee-cores": (int, max(1, usable_cores()), "cores with which the hub checks"),
        "replay": (int, 2, "tasks that csci verify executes again here"),
        "tunnels": (int, 0, "public addresses to open; without any, only this computer can reach the hub"),
        "port": (int, 0, "port of the hub (default: any free one)"),
        "name": (str, "Citizen Scientific scale test", "the hub's name"),
    }
    parser.add_argument("directory", type=Path, metavar="DIR", help="an empty directory for everything")
    limits = defaults.pop("limits", [10**12])
    parser.add_argument(
        "--limits", type=whole, nargs="+", default=limits, help="search all numbers below each of these"
    )
    for name, (kind, default, text) in given.items():
        chosen = defaults.get(name.replace("-", "_"), default)
        parser.add_argument(f"--{name}", type=kind, default=chosen, help=f"{text} (default: {chosen})")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    command = commands.add_parser("hub", help="run the test, except for the computing")
    _hub_options(command)
    command.set_defaults(run=perform)

    command = commands.add_parser("volunteer", help="let this computer take part")
    command.add_argument("directory", type=Path, metavar="DIR", help="a directory for everything")
    command.add_argument("--address", type=Path, metavar="FILE", help="address.json (default: wait for the workflow's)")
    command.add_argument("--name", required=True, help="name of this computer, shown on the dashboard")
    command.add_argument("--number", type=int, default=0, help="which of the hub's addresses to begin with")
    command.add_argument("--cores", type=int, help="cores to use (default: all)")
    command.add_argument("--liar", action="store_true", help="give one core to somebody who lies")
    command.add_argument(
        "--vanishing", action="store_true", help="give one core to somebody who disappears for a while"
    )
    command.add_argument("--vanish-after", type=float, nargs=2, default=(40.0, 160.0), metavar=("LEAST", "MOST"))
    command.add_argument(
        "--away-seconds", type=float, default=150.0, help="how long somebody who disappeared stays away"
    )
    command.add_argument(
        "--goodbye-seconds", type=float, default=300.0, help="end when the hub has been gone for so long"
    )
    command.add_argument("--wait-minutes", type=float, default=15.0, help="how long to wait for the address")
    command.add_argument("--minutes", type=float, default=120.0, help="end at the latest after this time")
    command.set_defaults(run=volunteer)

    command = commands.add_parser("report", help="add what the volunteers' computers say, and check the evidence here")
    command.add_argument("directory", type=Path, metavar="RESULTS", help="the results of the hub's computer")
    command.add_argument(
        "machines", type=Path, metavar="DIR", help="where the reports of the volunteers' computers are"
    )
    command.add_argument("--replay", type=int, default=10, help="tasks to execute again here (default: 10)")
    command.set_defaults(run=report)

    command = commands.add_parser("follow", help="show the output of a hub that was started in the background")
    command.add_argument("directory", type=Path, metavar="DIR")
    command.add_argument("pid", type=int)
    command.add_argument("--until-open", action="store_true", help="only until volunteers may come")
    command.set_defaults(run=follow)

    command = commands.add_parser("rehearse", help="everything in small, on this computer, in a minute or two")
    small = {"limits": [10**9, 10**10], "piece": 10**8, "warm_up": 10**8, "warm_up_piece": 4 * 10**6, "expect": 5}
    _hub_options(command, **small, patience=60.0, minutes=10.0, referee_cores=1, replay=3)
    command.set_defaults(run=rehearse)

    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:2] == ["harness", "--"]:  # not for people
        return harness(arguments[2:])
    args = parser.parse_args(arguments)
    try:
        return int(args.run(args))
    except Failed as exc:
        print(f"scale_test.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
