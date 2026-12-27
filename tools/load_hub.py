"""How much can one hub take? A real hub over real HTTP, with real signatures and a real disk. Only the computing is left out.

    uv run python tools/load_hub.py work     # volunteers that hand in results as fast as they can
    uv run python tools/load_hub.py beat     # volunteers that only say that they are still computing

docs/status.md quotes the answers. The volunteers run on the same computer, so it needs a few cores to spare.
"""

from __future__ import annotations

import argparse
import multiprocessing
import random
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).parents[1]))  # for tests.hub.world

from tests.hub.world import World, simple_graph, truth

from csci import quorum
from csci.canonical import digest_bytes
from csci.client import HubClient, KnownHubs
from csci.evidence import Attestation, LogView, Vote
from csci.hub.config import HubConfig
from csci.hub.server import background_hub
from csci.identity import Identity
from csci.model import policy_digest
from csci.protocol import LeaseReply, LeaseRequest, VoteRequest
from csci.runtime.abi import RUNTIME_ID
from csci.worker.witness import current_checkpoint

PROCESSES = 3
MOST = 2**26  # bytes in an answer


def serve(root: Path, url: Any, stop: Any) -> None:
    """The hub, in a process of its own. Nobody computes here, so its referee has nothing to do either."""
    patient = {"starvation_seconds": 1e6, "straggler_seconds": 1e6, "max_leases_per_worker": 1000}
    config = HubConfig(trusted_proxies=("127.0.0.1",), audit_rate=0, idle_audits=False, **patient)
    with background_hub(root, config) as (_, address):
        url.put(address)
        stop.wait()


def elsewhere(request: httpx.Request) -> None:
    """Every request seems to come from another network. Otherwise only the limit per network would be measured."""
    request.headers["X-Forwarded-For"] = ".".join(str(random.randrange(1, 220)) for _ in range(4))  # noqa: S311


def volunteer(kind: str, me: Identity, url: str, home: Path, slots: int, seconds: float, begin: Any, done: Any) -> None:
    http = httpx.Client(timeout=30, trust_env=False, event_hooks={"request": [elsewhere]})
    client = HubClient(url, KnownHubs(home / f"{me.id[-12:]}.json"), me, http=http)
    _, seen = current_checkpoint(client)
    view = LogView(size=seen.size, root="sha256:" + seen.root.hex())
    request = LeaseRequest(slots=slots, memory_bytes=2**32, runtime=RUNTIME_ID)

    def ask() -> LeaseReply:
        return LeaseReply.from_wire(client.post("/v1/leases", request, MOST))

    held, count = ask().leases if kind == "beat" else [], 0
    begin.wait()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if kind == "beat":
            client.post(f"/v1/leases/{held[count % len(held)].lease}/heartbeat")
            count += 1
            continue
        for grant in ask().leases:
            outcome, outputs = truth(grant.unit)
            for data in outputs:
                client.upload(f"/v1/leases/{grant.lease}/outputs", data)
            fields = {"unit": grant.unit.key, "policy": policy_digest(grant.policy), "outcome": outcome.digest}
            vote = Vote.sign(Attestation(hub=client.hub, worker=me.id, log=view, **fields), me)
            client.post(f"/v1/leases/{grant.lease}/result", VoteRequest(vote=vote, outcome=outcome))
            count += 1
    done.put(count)


def volunteers(names: list[str], kind: str, *rest: Any) -> None:
    people = [Identity.from_seed(digest_bytes(name.encode()).encode()[7:39]) for name in names]  # as World.join does
    threads = [threading.Thread(target=volunteer, args=(kind, me, *rest)) for me in people]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def measure(kind: str, people: int, slots: int, seconds: float, tasks: int) -> float:
    """What the hub took per second."""
    begin, stop = multiprocessing.Barrier(people + 1), multiprocessing.Event()
    url, done = multiprocessing.Queue(), multiprocessing.Queue()
    names = [f"volunteer {number}" for number in range(people)]
    with tempfile.TemporaryDirectory(prefix="csci-load-") as scratch:
        world = World(Path(scratch) / "hub")
        world.submit(simple_graph(tasks, verify=quorum(2)))
        for name in names:
            world.join(name, approved=True)
        world.hub.close()
        hub = multiprocessing.Process(target=serve, args=(Path(scratch) / "hub", url, stop))
        hub.start()
        rest = (kind, url.get(), Path(scratch), slots, seconds, begin, done)
        crowd = [
            multiprocessing.Process(target=volunteers, args=(names[n::PROCESSES], *rest)) for n in range(PROCESSES)
        ]
        for process in crowd:
            process.start()
        begin.wait()
        started = time.monotonic()
        total = sum(done.get() for _ in names)
        took = time.monotonic() - started
        stop.set()
        for process in (*crowd, hub):
            process.join()
    return total / took


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=("work", "beat"))
    for name, default in (("people", 24), ("slots", 8), ("seconds", 10), ("tasks", 20_000)):
        parser.add_argument(f"--{name}", type=int, default=default)
    args = parser.parse_args()
    rate = measure(args.kind, args.people, args.slots, args.seconds, args.tasks)
    print(
        f"{rate:.0f} {'results' if args.kind == 'work' else 'signs of life'} per second from {args.people} volunteers"
    )


if __name__ == "__main__":
    main()
