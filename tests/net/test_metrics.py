"""What the operator's monitoring sees of a hub."""

from __future__ import annotations

import math
import multiprocessing
import re
import socket
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from starlette.routing import Route

from csci import quorum
from csci.hub import metrics
from csci.hub.app import create_app
from csci.hub.backups import STAMP
from csci.hub.meter import KINDS, SECONDS, Meter, kind_of
from csci.hub.metrics import Listener, Observed, Page
from csci.hub.server import Service
from tests.hub.world import World, outcome_with, output_of, simple_graph
from tests.net.support import Wire, eventually

Numbers = dict[str, float]


def read(text: str) -> Numbers:
    """Parse the format as strictly as Prometheus does. Every number under its name and labels, as they were written."""
    found: Numbers = {}
    kinds: dict[str, str] = {}
    assert text.endswith("\n")
    for line in text.splitlines():
        if line.startswith("# HELP "):
            name = line.split()[2]
            assert name not in kinds, f"{name} comes twice"
            assert len(line.split()) > 3, f"what is {name}?"
            kinds[name] = ""
        elif line.startswith("# TYPE "):
            _, _, name, kind = line.split()
            assert kinds[name] == "", "the explanation comes first"
            assert kind in ("gauge", "counter", "histogram")
            assert kind != "counter" or name.endswith("_total")
            kinds[name] = kind
        else:
            match = re.fullmatch(r'(csci_[a-z_]+)((?:\{[a-z]+="[^"\\\n]*"(?:,[a-z]+="[^"\\\n]*")*\})?) (\S+)', line)
            assert match is not None, line
            family = re.sub(r"_(bucket|sum|count)$", "", match[1]) if match[1] not in kinds else match[1]
            assert kinds[family], line
            assert match[1] + match[2] not in found, f"{line} comes twice"
            found[match[1] + match[2]] = float(match[3])
    return found


@pytest.fixture
def page(world: World) -> Page:
    return Page(world.hub, lambda: {"ok": True, "checks": {"disk": True, "referee": False}})


# --- counting -------------------------------------------------------------------------------------------


def test_every_path_of_the_hub_has_a_kind(world: World) -> None:
    """Whoever adds one decides what it is about. Everything else is the same to us, or strangers could fill our memory."""
    routes = [route for route in create_app(world.hub).routes if isinstance(route, Route)]
    for route in routes:
        for method in (route.methods or set()) - {"HEAD"}:
            assert kind_of(method, re.sub(r"\{\w+\}", "x", route.path)) != "other", f"{method} {route.path}"
    for method, path in [
        ("GET", "/wp-login.php"),
        ("DELETE", "/v1/runs"),
        ("POST", "/"),
        ("GET", ""),
        ("GET", "/v2/hub"),
        ("PUT", "/v1/leases"),
        ("GET", "/" * 50_000),
        ("PROPFIND", "/v1/log/checkpoint"),
    ]:
        assert kind_of(method, path) == "other", path[:40]
    assert kind_of("POST", f"/v1/leases/{'0' * 32}/result") == "result"
    assert kind_of("PUT", f"/v1/leases/{'0' * 32}/outputs/sha256:{'0' * 64}") == "upload"


def test_requests_are_counted_when_their_answer_begins(world: World, page: Page) -> None:
    wire = Wire(world)
    wire.app = Observed(wire.app, world.hub.meter)  # type: ignore[assignment]
    me = world.join("me")
    assert wire.signed(me, "POST", "/v1/leases", b'{"memory_bytes":1,"runtime":"other","slots":1}').status == 409
    for _ in range(3):
        wire.ask("GET", "/v1/hub")
    wire.ask("GET", "/v1/no-such-thing")
    wire.close()
    numbers = read(page.text())
    assert numbers['csci_requests_total{kind="lease",status="409"}'] == 1
    assert numbers['csci_requests_total{kind="lease",status="200"}'] == 0, (
        "what has not happened yet is zero, not absent"
    )
    assert numbers['csci_requests_total{kind="read",status="200"}'] == 3
    assert numbers['csci_requests_total{kind="other",status="404"}'] == 1
    assert numbers['csci_request_seconds_count{kind="read"}'] == 3
    assert 0 < numbers['csci_request_seconds_sum{kind="read"}'] < 30
    assert numbers["csci_write_seconds_count"] == numbers["csci_write_wait_seconds_count"] > 0


def test_times_fall_into_the_right_bucket() -> None:
    meter = Meter()
    for seconds in (0.0, SECONDS[0], SECONDS[0] * 1.01, SECONDS[-1], 3600.0):
        meter.request("result", 200, seconds)
    buckets, total = meter.sums().durations("result")
    assert (buckets[0], buckets[1], buckets[-2], buckets[-1]) == (2, 1, 1, 1)
    assert total == pytest.approx(3600 + sum((SECONDS[0], SECONDS[0] * 1.01, SECONDS[-1])))
    assert meter.sums().requests()["result", 200] == 5
    meter.request("result", 299, 0)
    assert meter.sums().requests()["result", 0] == 1


def count_in(file: Path, row: int, rows: int, times: int) -> None:
    meter = Meter(file, row=row, rows=rows)
    crowd = [
        threading.Thread(target=lambda: [meter.request("result", 200, 0.02) for _ in range(times // 4)])
        for _ in range(4)
    ]
    for thread in crowd:
        thread.start()
    for thread in crowd:
        thread.join()


def test_the_numbers_of_several_processes_add_up(tmp_path: Path) -> None:
    """Also when one of them dies and another takes its place. A counter that goes back looks like a restart."""
    file, rows = tmp_path / "metrics", 4
    mine = Meter(file, rows=rows, create=True)
    mine.request("result", 200, 0.02)
    start = multiprocessing.get_context("spawn").Process
    for generation in range(1, 3):
        children = [start(target=count_in, args=(file, row, rows, 400)) for row in range(1, rows)]
        for child in children:
            child.start()
        for child in children:
            child.join(60)
            assert child.exitcode == 0
        sums = mine.sums()
        assert sums.requests()["result", 200] == 1 + generation * 3 * 400
        buckets, total = sums.durations("result")
        assert sum(buckets) == 1 + generation * 3 * 400
        assert total == pytest.approx(0.02 * sum(buckets))
    hub, checks = mine.sums().processor_seconds()
    assert hub > 0 and checks >= 0
    mine.close()
    again = Meter(file, rows=rows, create=True)
    assert again.sums().requests()["result", 200] == 0, "a hub that starts again counts from the beginning"
    again.close()


def test_a_row_that_does_not_exist() -> None:
    with pytest.raises(ValueError, match="no such row"):
        Meter(row=1)


# --- measuring ------------------------------------------------------------------------------------------


def test_what_there_is(world: World, page: Page) -> None:
    hub, now = world.hub, world.clock
    for name in ("mallory", "malice"):
        world.join(name, streak=9)
    world.submit(simple_graph(1, name="lie", verify=quorum(2)))
    for name in ("mallory", "malice"):
        world.work(world.people[name], lambda unit: outcome_with(b"a lie about " + output_of(unit)))
    with hub.db.write() as tx:
        tx.execute("INSERT INTO audits (job, priority, not_before) SELECT id, 1, ? FROM jobs", (now() - 500,))
    numbers = read(page.text())
    assert (numbers["csci_audits_waiting"], numbers["csci_audit_oldest_seconds"]) == (1, 500)
    assert numbers['csci_tasks{state="accepted"}'] == 1
    assert numbers["csci_last_accepted_timestamp_seconds"] == now()
    world.referee()

    world.submit(simple_graph(4, name="open", args=["open"], verify=quorum(2)))
    for name, lie in (("honest", False), ("odd", True)):
        (grant,) = world.lease(world.join(name, streak=9), 1)
        if lie:
            world.answer(world.people[name], grant, lambda unit: outcome_with(b"odd"))
    with hub.db.write() as tx:
        tx.execute("UPDATE jobs SET state = 'review', review = 'dispute' WHERE id = (SELECT max(id) FROM jobs)")
    now.time += 90
    (hub.root / STAMP).touch()

    fresh = Page(hub, lambda: {"ok": False, "checks": {"disk": True, "referee": False}})
    numbers = read(fresh.text())
    expected = {
        'csci_tasks{state="open"}': 3,
        'csci_tasks{state="review"}': 1,
        'csci_tasks{state="failed"}': 0,
        'csci_runs{state="running"}': 1,
        'csci_runs{state="retracted"}': 1,
        'csci_reviews_waiting{reason="dispute"}': 1,
        'csci_reviews_waiting{reason="operator"}': 0,
        'csci_review_oldest_seconds{reason="dispute"}': 90,
        'csci_log_entries_total{kind="retract"}': 1,
        'csci_log_entries_total{kind="run"}': 2,
        "csci_results_rejected_total": 2,
        "csci_volunteers": 4,
        "csci_volunteers_active": 4,
        "csci_volunteers_overruled": 2,
        "csci_leases": 1,
        "csci_audits_waiting": 0,
        "csci_referee_cores": 1,
        'csci_health{check="disk"}': 1,
        'csci_health{check="referee"}': 0,
    }
    assert {name: numbers[name] for name in expected} == expected
    assert numbers["csci_database_bytes"] > 50_000
    assert numbers["csci_disk_free_bytes"] > numbers["csci_disk_reserve_bytes"] == 0
    assert abs(numbers["csci_backup_timestamp_seconds"] - time.time()) < 60
    text = fresh.text()
    for name, person in world.people.items():
        assert name not in text and person.id[8:20] not in text, "nobody is named"
    for (network,) in world.rows("SELECT network FROM workers"):
        assert str(network) not in text


def test_the_log_is_counted_as_it_grows(world: World, page: Page, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(metrics, "FRESH_SECONDS", 0)
    for count in range(1, 4):
        world.submit(simple_graph(1, name=f"run-{count}", args=[count]))
        assert read(page.text())['csci_log_entries_total{kind="run"}'] == count


def test_many_who_ask_cost_no_more_than_one(world: World, page: Page, monkeypatch: pytest.MonkeyPatch) -> None:
    looked = []
    lines = Page._lines
    monkeypatch.setattr(Page, "_lines", lambda self: looked.append(1) or lines(self))
    assert len({page.text() for _ in range(50)}) == 1
    assert len(looked) == 1


def test_everything_has_a_line_from_the_beginning(page: Page) -> None:
    """An alert about something that is absent never fires, and nobody notices."""
    numbers = read(page.text())
    for kind in KINDS:
        assert numbers[f'csci_requests_total{{kind="{kind}",status="500"}}'] == 0
        assert numbers[f'csci_request_seconds_bucket{{kind="{kind}",le="+Inf"}}'] == 0
    assert not any(math.isnan(value) for value in numbers.values())
    assert "csci_backup_timestamp_seconds" not in numbers, "there is none yet, and no number would be true"


# --- the listener ---------------------------------------------------------------------------------------


@pytest.fixture
def listener(page: Page, monkeypatch: pytest.MonkeyPatch) -> Iterator[Listener]:
    monkeypatch.setattr(metrics._Handler, "timeout", 0.5)
    listener = Listener(page, "127.0.0.1", 0)
    listener.start()
    yield listener
    listener.stop()


def test_asking_for_the_numbers(listener: Listener, page: Page, monkeypatch: pytest.MonkeyPatch) -> None:
    url = f"http://127.0.0.1:{listener.port}"
    answer = httpx.get(f"{url}/metrics")
    assert answer.status_code == 200
    assert answer.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert "access-control-allow-origin" not in answer.headers, "a page that the operator visits cannot read it"
    assert read(answer.text) == read(page.text())
    assert httpx.get(f"{url}/").status_code == 404
    assert httpx.post(f"{url}/metrics").status_code == 501
    monkeypatch.setattr(page, "_lines", lambda: iter([str(1 / 0)]))
    monkeypatch.setattr(metrics, "FRESH_SECONDS", 0)
    assert httpx.get(f"{url}/metrics").status_code == 500


def test_somebody_who_connects_and_says_nothing(listener: Listener) -> None:
    with socket.create_connection(("127.0.0.1", listener.port)), socket.create_connection(("127.0.0.1", listener.port)):
        assert httpx.get(f"http://127.0.0.1:{listener.port}/metrics", timeout=30).status_code == 200


def test_a_served_hub_counts_everything(tmp_path: Path) -> None:
    """The real server, the real checks of its health, and the processor time that it takes."""
    world = World(tmp_path / "hub", audit_rate=0)
    service = Service(world.hub, tick_seconds=0.01)
    service.start()
    try:
        numbers = read(Page(world.hub, service.health).text())
        assert {name: numbers[f'csci_health{{check="{name}"}}'] for name in service.health()["checks"]} == {
            "housekeeping": 1,
            "referee": 1,
            "disk": 1,
            "operator": 1,
        }
        eventually(lambda: world.hub.meter.sums().processor_seconds()[0] > 0)
    finally:
        service.stop()
        world.hub.close()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot delete a file that is in use")
def test_a_hub_that_starts_while_the_last_one_is_still_ending(tmp_path: Path) -> None:
    before = Meter(tmp_path / "metrics", create=True)
    before.count("rejected")
    after = Meter(tmp_path / "metrics", create=True)
    before.count("rejected")
    assert after.sums().events("rejected") == 0, "the old one counts for itself"
