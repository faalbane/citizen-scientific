"""``deploy/monitoring``: every alert fires when it should, and asks for numbers that a hub really offers."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from csci.hub.backups import STAMP
from csci.hub.metrics import Page
from tests.hub.world import World, simple_graph

ROOT = Path(__file__).parents[2]
MONITORING = ROOT / "deploy" / "monitoring"
ALERTS = (MONITORING / "alerts.yml").read_text(encoding="utf-8")
DASHBOARD = (MONITORING / "dashboards" / "csci-hub.json").read_text(encoding="utf-8")
NAMES = re.findall(r"- alert: (\w+)", ALERTS)
PROMTOOL = shutil.which("promtool")

needs_promtool = pytest.mark.skipif(PROMTOOL is None, reason="needs promtool, from https://prometheus.io")


def page_of(world: World) -> str:
    """Everything a hub can offer, once something has been accepted and saved."""
    world.submit(simple_graph(1))
    for name in ("a", "b"):
        world.work(world.join(name, approved=True))
    (world.root / STAMP).touch()
    return Page(world.hub, lambda: {"ok": True, "checks": {"disk": True, "operator": True, "referee": True}}).text()


@pytest.fixture
def page(tmp_path: Path) -> str:
    world = World(tmp_path / "hub", audit_rate=0)
    text = page_of(world)
    world.hub.close()
    return text


@pytest.mark.parametrize("text", [ALERTS, DASHBOARD], ids=["alerts", "dashboard"])
def test_what_is_asked_for_exists(text: str, page: str) -> None:
    """A rule about a number with another name is never true, and nobody notices."""
    asked = set(re.findall(r"\bcsci_[a-z_]+", text))
    offered = set(re.findall(r"^(csci_[a-z_]+)", page, re.MULTILINE))
    assert len(asked) > 8
    assert asked <= offered
    for name, label, value in re.findall(r'(csci_[a-z_]+)\{[^}]*?([a-z]+)\\?="([a-z]+)\\?"', text):
        assert re.search(rf'^{name}(_bucket)?\{{.*{label}="{value}"', page, re.MULTILINE), (name, label, value)


def test_every_alert_is_explained() -> None:
    runbook = (ROOT / "docs" / "operating-a-hub.md").read_text(encoding="utf-8")
    assert len(NAMES) == len(set(NAMES)) >= 8
    for name in NAMES:
        assert f"docs/operating-a-hub.md#{name.lower()}\n" in ALERTS, name
        assert f"\n### {name}\n" in runbook, name


@needs_promtool
def test_prometheus_understands_the_page(page: str) -> None:
    assert PROMTOOL is not None
    checked = subprocess.run([PROMTOOL, "check", "metrics"], input=page, capture_output=True, text=True, check=False)
    assert (checked.returncode, checked.stderr) == (0, "")


@needs_promtool
def test_prometheus_understands_its_settings() -> None:
    assert PROMTOOL is not None
    checked = subprocess.run(
        [PROMTOOL, "check", "config", str(MONITORING / "prometheus.yml")], capture_output=True, text=True, check=False
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr


# --- when alerts fire -----------------------------------------------------------------------------------

# One number for every minute, in the notation of promtool: from 1, 600 more; rising by 60 each time; and so on.
HEALTHY = {
    "up": "1x600",
    "csci_info": "1x600",
    'csci_health{check="disk"}': "1x600",
    'csci_health{check="operator"}': "1x600",
    'csci_tasks{state="open"}': "100x600",
    "csci_volunteers_active": "10x600",
    "csci_last_accepted_timestamp_seconds": "0+60x600",
    'csci_review_oldest_seconds{reason="audit"}': "60x600",
    'csci_review_oldest_seconds{reason="operator"}': "99999x600",
    "csci_audit_oldest_seconds": "3600x600",
    'csci_log_entries_total{kind="retract"}': "3x600",
    "csci_disk_free_bytes": "100000000000-1000000x600",
    "csci_disk_reserve_bytes": "1073741824x600",
    "csci_backup_timestamp_seconds": "0x600",
    'csci_requests_total{kind="lease", status="500"}': "0x600",
    'csci_request_seconds_bucket{kind="lease", le="0.1"}': "0+100x600",
    'csci_request_seconds_bucket{kind="lease", le="2.5"}': "0+100x600",
    'csci_request_seconds_bucket{kind="lease", le="+Inf"}': "0+100x600",
    "csci_write_seconds_sum": "0+6x600",
}
NOTHING_SETTLED = {"csci_last_accepted_timestamp_seconds": "60x600"}
SLOW_ANSWERS = {f'csci_request_seconds_bucket{{kind="lease", le="{limit}"}}': "0+98x600" for limit in ("0.1", "2.5")}
CASES: dict[str, tuple[dict[str, str], list[str]]] = {
    "a hub that does its work wakes nobody": ({}, []),
    "one that is gone": ({"up": "1x500 0x100"}, ["HubIsDown"]),
    "one that cannot write any more": ({'csci_health{check="disk"}': "1x500 0x100"}, ["HubIsUnhealthy"]),
    "one that overruled too many": ({'csci_health{check="operator"}': "1x500 0x100"}, ["HubNeedsADecision"]),
    "volunteers who get nowhere": (NOTHING_SETTLED, ["NothingIsAccepted"]),
    "nobody is there": ({**NOTHING_SETTLED, "csci_volunteers_active": "0x600"}, []),
    "nothing is left to do": ({**NOTHING_SETTLED, 'csci_tasks{state="open"}': "0x600"}, []),
    "a computation that waits for the hub": (
        {'csci_review_oldest_seconds{reason="audit"}': "0+60x600"},
        ["CheckingFallsBehind"],
    ),
    "audits that nobody gets to": ({"csci_audit_oldest_seconds": "0+60x600"}, ["CheckingFallsBehind"]),
    "a lie that was found": ({'csci_log_entries_total{kind="retract"}': "3x580 4x20"}, ["ResultWasRetracted"]),
    "a disk that is nearly full": ({"csci_disk_free_bytes": "1900000000x600"}, ["DiskFillsUp"]),
    "one that will be full in two days": ({"csci_disk_free_bytes": "100000000000-50000000x600"}, ["DiskFillsUp"]),
    "no backup at all": ({"csci_backup_timestamp_seconds": ""}, ["NoRecentBackup"]),
    "an old backup": ({"csci_backup_timestamp_seconds": "-200000x600"}, ["NoRecentBackup"]),
    "a bug": ({'csci_requests_total{kind="lease", status="500"}': "0x595 1x5"}, ["HubMakesMistakes"]),
    "volunteers who wait": (SLOW_ANSWERS, ["HubIsSlow"]),
    "a database that is always written to": ({"csci_write_seconds_sum": "0+55x600"}, ["HubIsSlow"]),
}


def series(name: str) -> str:
    """With the labels that Prometheus adds."""
    metric, _, labels = name.partition("{")
    return f'{metric}{{job="csci-hub", instance="h"{", " + labels if labels else "}"}'


@needs_promtool
def test_alerts_fire_when_they_should_and_alone(tmp_path: Path) -> None:
    assert {name for _, firing in CASES.values() for name in firing} == set(NAMES), "every alert has a case"
    shutil.copy(MONITORING / "alerts.yml", tmp_path)
    tests = [
        {
            "name": name,
            "interval": "1m",
            "input_series": [
                {"series": series(metric), "values": values}
                for metric, values in {**HEALTHY, **changes}.items()
                if values
            ],
            "promql_expr_test": [
                {
                    "expr": 'count by (alertname) (ALERTS{alertstate="firing"})',
                    "eval_time": "10h",
                    "exp_samples": [{"labels": f'{{alertname="{alert}"}}', "value": 1} for alert in firing],
                }
            ],
        }
        for name, (changes, firing) in CASES.items()
    ]
    plan = {"rule_files": ["alerts.yml"], "evaluation_interval": "1m", "tests": tests}
    (tmp_path / "tests.yml").write_text(json.dumps(plan), encoding="utf-8")  # JSON is YAML as well
    assert PROMTOOL is not None
    result = subprocess.run(
        [PROMTOOL, "test", "rules", str(tmp_path / "tests.yml")], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
