"""``csci demo``: the whole system on one computer, in about a minute.

A hub, three honest volunteers and a cheat work on two of the example computations. All of it is the real thing: the hub
serves HTTP, each volunteer is the harness behind ``csci work`` with a key and a cache of its own, and the cheat differs from
the others in a single method. Nothing leaves this computer, and everything is kept in a temporary directory.
"""

from __future__ import annotations

import logging
import re
import tempfile
import threading
import time
import zipfile
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from csci.blobs import BlobStore
from csci.bundle import export_bundle
from csci.canonical import digest_bytes
from csci.cli.computations import submit_graph
from csci.cli.console import Console, logging_to_stderr
from csci.cli.errors import BAD, FINE, CliError
from csci.cli.operator import check_can_listen
from csci.cli.values import format_size, plural
from csci.cli.volunteer import self_test
from csci.client import HubClient, HubRefused, KnownHubs
from csci.evidence import AcceptEntry
from csci.hub import queries
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.hub.decisions import MIN_STRIKES
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.loader import example_path, load_graph
from csci.model import CertificatePolicy, Outcome
from csci.protocol import LeaseGrant, RegisterRequest
from csci.runtime.sandbox import SandboxResult
from csci.verify import verify_bundle
from csci.worker.agent import Agent, Options
from csci.worker.platform import platform_name

LIMIT: Final = 10**7
PRIMES: Final = {"limit": str(LIMIT), "segments": "12", "fan_in": "12"}
FOLDING: Final = {"seeds": "6"}

# The demo needs a few megabytes, however full the disk is. And on four cores, spare time is for the volunteers.
SETTINGS: Final = HubConfig(name="Demo hub", min_free_bytes=0, idle_audits=False)

PATIENCE_SECONDS: Final = 900.0


@dataclass(frozen=True)
class Known:
    """A result that others have published."""

    what: str
    pattern: str  # finds it in the output of our own computation
    published: str
    source: str


KNOWN_PRIMES: Final = (
    Known(f"primes below {LIMIT:,}", r"^primes (\d+)$", "664579", "OEIS A006880"),
    Known(f"twin primes below {LIMIT:,}", r"^twins (\d+)$", "58980", "OEIS A007508"),
    Known("widest gap between them", r"^gap (\d+ after \d+)\nprimes", "154 after 4652353", "OEIS A005250, A002386"),
)
KNOWN_FOLD: Final = Known("lowest energy of the protein", r"^energy (-?\d+)$", "-9", "Shmygelska and Hoos 2005")


# --- the cast -------------------------------------------------------------------------------------------


class Cheat(Agent):
    """A volunteer that adds 1 to a number in every result. Its keys, signatures and manners are impeccable."""

    def outcome_to_report(self, grant: LeaseGrant, result: SandboxResult) -> Outcome:
        outputs = result.execution.outputs  # the very bytes that are uploaded next
        for name in outputs.keys() - {"stderr"}:
            outputs[name] = falsify(outputs[name])
        digests = {name: digest_bytes(data) for name, data in outputs.items()}
        outcome = result.execution.outcome.model_copy(update={"outputs": digests})
        return super().outcome_to_report(grant, replace(result, execution=replace(result.execution, outcome=outcome)))


def falsify(data: bytes) -> bytes:
    """Add 1 to the last number in ``data``."""
    return re.sub(rb"\d+(?=\D*\Z)", lambda number: b"%d" % (int(number[0]) + 1), data)


class Volunteer:
    """Somebody with a key, a cache and a harness, which runs on a thread of its own."""

    def __init__(self, name: str, url: str, home: Path, harness: type[Agent] = Agent, slots: int = 1) -> None:
        self.identity = Identity.generate()
        self.client = HubClient(url, KnownHubs(home / "known_hubs.json"), self.identity)
        options = Options(name=name, slots=slots, until_idle=True)
        self.agent = harness(self.client, self.identity, options, cache=home / "cache", state=home / "state")
        self.error: Exception | None = None
        self._thread = threading.Thread(target=self._work, name=f"csci-{name}", daemon=True)
        self.client.post("/v1/workers", RegisterRequest(name=name, platform=platform_name()))

    def start(self) -> None:
        self._thread.start()

    def _work(self) -> None:
        try:
            self.agent.run()
        except Exception as exc:
            self.error = exc

    def stop(self) -> None:
        self.agent.abandon()
        if self._thread.is_alive():
            self._thread.join(20)
        self.client.close()


# --- the play -------------------------------------------------------------------------------------------


def run(console: Console, *, port: int = 0, keep: bool = False) -> int:
    """Play the whole demo. The exit status tells whether everything turned out as it should."""
    console.say("A hub, three honest volunteers and a cheat, all on this computer.", "bold")
    self_test()
    if port:
        check_can_listen("127.0.0.1", port)
    # The hub logs a warning whenever it overrules a volunteer. Here, that is part of the plot.
    with tempfile.TemporaryDirectory(prefix="csci-demo-") as scratch, logging_to_stderr(logging.ERROR):
        root = Path(scratch)
        Hub.create(root / "hub", SETTINGS.name)
        with background_hub(root / "hub", SETTINGS, port=port) as (hub, url):
            works = _Play(console, hub, url, root).perform()
            _suggest(console)
            if keep:
                _keep_open(console, url)
    return FINE if works else BAD


def _suggest(console: Console) -> None:
    primes = example_path("primes")
    if primes.is_relative_to(Path.cwd()):
        primes = primes.relative_to(Path.cwd())
    console.say()
    console.say("Next", "bold")
    console.table(
        [
            ("see whether this computer could contribute", "csci doctor"),
            ("run a computation without a hub", f"csci run {primes} -p limit=1e9 -p segments=64"),
            ("start a hub for a project of your own", "csci hub init my-hub"),
        ],
        indent="  ",
    )


def _keep_open(console: Console, url: str) -> None:
    console.say()
    console.say(f"The hub is still running. Its dashboard is at {url}/", "bold")
    console.say("Press Ctrl-C to stop it and to delete everything.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        console.say("Stopped.")


class _Play:
    """What happens on stage, and the narrator."""

    def __init__(self, console: Console, hub: Hub, url: str, root: Path) -> None:
        self._console, self._hub, self._url, self._root = console, hub, url, root
        self._started = time.monotonic()
        scientist = Identity.generate()
        hub.authorize(scientist.id, "the scientist")
        self._client = HubClient(url, KnownHubs(root / "scientist" / "known_hubs.json"), scientist)
        self._volunteers: list[Volunteer] = []
        self._names: dict[str, str] = {}
        self._entries_read = 0
        self._store = BlobStore(root / "downloads")

    def _tell(self, text: str) -> None:
        self._console.say(f"{time.monotonic() - self._started:5.1f} s  {text}")

    def perform(self) -> bool:
        with closing(self._client):
            try:
                primes, folding = self._compute()
                right = self._compare(primes, folding)
                return self._check_evidence(primes) and right
            finally:
                for volunteer in self._volunteers:
                    volunteer.stop()

    # --- first act: computing --------------------------------------------------------------------------

    def _compute(self) -> tuple[str, str]:
        friends = [self._invite(name) for name in ("ada", "grace", "alan")]
        for friend in friends:
            # Everybody here has the same address, so the hub would take them for one household and check all they do. An
            # operator can vouch for people, as with `csci hub approve`.
            self._hub.approve(friend.identity.id)
        mallory = self._invite("mallory", Cheat, slots=2)
        self._tell(f"The hub is at {self._url}. Its operator vouches for ada, grace and alan.")
        self._tell("mallory is a stranger, and adds 1 to a number in every result before signing it.")

        primes = self._submit("primes", PRIMES)
        mallory.start()
        self._wait_until(lambda: mallory.agent.finished >= MIN_STRIKES)
        lies = plural(mallory.agent.finished, "made-up result")
        self._tell(f"mallory was quick and has returned {lies}. Now the others join in.")
        folding = self._submit("folding", FOLDING)
        for friend in friends:
            friend.start()
        self._watch(mallory, [primes, folding])
        return primes, folding

    def _invite(self, name: str, harness: type[Agent] = Agent, slots: int = 1) -> Volunteer:
        volunteer = Volunteer(name, self._url, self._root / name, harness, slots)
        self._volunteers.append(volunteer)
        self._names[volunteer.identity.id] = name
        return volunteer

    def _submit(self, example: str, parameters: dict[str, str]) -> str:
        graph = load_graph(example_path(example), parameters)
        run = submit_graph(self._client, graph)
        manifest = graph.manifest()
        self._tell(f"Submitted {run}: {manifest.title} ({plural(len(manifest.nodes), 'task')})")
        return run

    def _wait_until(self, reached: Callable[[], bool]) -> None:
        deadline = time.monotonic() + PATIENCE_SECONDS
        while not reached():
            for volunteer in self._volunteers:
                suspended = isinstance(volunteer.agent, Cheat) and isinstance(volunteer.error, HubRefused)
                if volunteer.error is not None and not suspended:
                    raise volunteer.error
            if time.monotonic() > deadline:
                raise CliError(
                    f"the demo has not finished within {PATIENCE_SECONDS / 60:.0f} minutes. This computer is too busy."
                )
            time.sleep(0.2)

    def _watch(self, mallory: Volunteer, running: list[str]) -> None:
        """Report what becomes of the lies and of the computations until all is done."""
        member = True

        def finished() -> bool:
            nonlocal member
            # Look at the runs first and at the log second, so that nothing that led to the end goes unreported.
            summaries = [queries.run(self._hub, run) for run in running]
            self._report_lies(mallory)
            record = queries.worker(self._hub, mallory.identity.id)
            if member and record["status"] == "suspended":
                member = False
                self._tell(f"mallory is suspended after {record['rejected']} wrong results and gets no more tasks.")
            for summary in summaries:
                if summary["state"] != "running":
                    running.remove(summary["id"])
                    self._tell(f"{summary['id']} {summary['state']}, {plural(summary['done'], 'task')} done.")
            if running:
                tasks = queries.stats(self._hub)["tasks"]
                self._console.progress(f"{plural(tasks['accepted'], 'task')} settled, more to come")
            return not running

        self._wait_until(finished)

    def _report_lies(self, mallory: Volunteer) -> None:
        """Read the news in the hub's public log: every accepted result lists the votes that were overruled."""
        with self._hub.db.read() as tx:
            size = self._hub.log.size(tx)
            entries = [self._hub.log.entry(tx, index) for index in range(self._entries_read, size)]
            self._entries_read = size
            for entry in entries:
                if not isinstance(entry, AcceptEntry):
                    continue
                if mallory.identity.id not in {vote.attestation.worker for vote in entry.dissent}:
                    continue
                query = "SELECT n.id FROM nodes n JOIN jobs j ON j.id = n.job WHERE j.unit_key = ?"
                task = tx.execute(query, (entry.unit.key,)).fetchone()["id"]
                if isinstance(entry.policy, CertificatePolicy):
                    self._tell(f"Caught: the checker program refused mallory's result for {task}.")
                else:
                    others = " and ".join(self._names[vote.attestation.worker] for vote in entry.votes)
                    self._tell(
                        f"Caught: mallory and {others} disagree about {task}. The hub ran it itself, and mallory is wrong."
                    )

    # --- second act: are the results right? ------------------------------------------------------------

    def _compare(self, primes: str, folding: str) -> bool:
        table = self._output(primes, "total", "stdout")
        fold = self._output(folding, "best", "out/fold.txt")
        rows, right = [("Results", "this demo", "published", "source")], True
        for known, text in [*((known, table) for known in KNOWN_PRIMES), (KNOWN_FOLD, fold)]:
            match = re.search(known.pattern, text, re.MULTILINE)
            found = match[1] if match else "nothing"
            right = right and found == known.published
            rows.append((known.what, _with_commas(found), _with_commas(known.published), known.source))
        self._console.say()
        self._console.table(rows)
        if not right:
            self._console.say("The results differ from the published ones. That should not be possible.", "red")
        return right

    def _output(self, run: str, task: str, name: str) -> str:
        results = self._client.get_json(f"/v1/runs/{run}")["results"]
        digest = next(result["outputs"][name]["digest"] for result in results if result["node"] == task)
        self._client.download(digest, self._store, 2**20)
        return self._store.get(digest).decode("utf-8")

    # --- third act: evidence ---------------------------------------------------------------------------

    def _check_evidence(self, run: str) -> bool:
        console, bundle, forged = self._console, self._root / "evidence.zip", self._root / "forged.zip"
        export_bundle(self._client, run, bundle, self._store)
        console.say()
        console.say(
            f"Evidence: {run} with everything needed to check it is one file of {format_size(bundle.stat().st_size)}."
        )
        console.say("Checking it like a stranger who trusts nobody, by running every task again:")
        report = verify_bundle(bundle, hub_key=self._hub.id, replay="all", on_progress=console.progress)
        works = report.verdict == "proven"
        console.say(f"  {report.summary().splitlines()[0]}", "green" if works else "red")
        for what, old, new in (
            ("the limit in the title", f"below {LIMIT:,}", f"below {LIMIT * 10:,}"),
            ("the number of primes", "primes 664579", "primes 664580"),
        ):
            forge(bundle, forged, old.encode(), new.encode())
            verdict = verify_bundle(forged, hub_key=self._hub.id, replay=0)
            works = works and verdict.verdict == "failed"
            console.say(f"Now somebody changes {what} in a copy of the file:")
            console.say(f"  {verdict.summary().splitlines()[0]}")
        return works


def _with_commas(text: str) -> str:
    return re.sub(r"\d+", lambda number: f"{int(number[0]):,}", text)


def forge(original: Path, forged: Path, old: bytes, new: bytes) -> None:
    """Copy a bundle and replace ``old`` by ``new``, as somebody might who wants to claim more than was computed."""
    with zipfile.ZipFile(original) as source, zipfile.ZipFile(forged, "w") as target:
        for member in source.infolist():
            target.writestr(member, source.read(member).replace(old, new))
