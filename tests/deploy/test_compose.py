"""``deploy/compose.yaml`` and the image, as an operator and two volunteers use them."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

IMAGE = os.environ.get("CSCI_IMAGE")
DEPLOY = Path(__file__).parents[2] / "deploy"
DOMAIN = "hub.csci.internal"  # for such names, Caddy makes a certificate by itself
GRAPH = "import csci; print(csci.__path__[0] + '/_examples/primes/graph.py')"

# Nobody outside may reach what the tests start. Volunteers find it by the name in the certificate.
OVERRIDE = f"""
services:
  caddy:
    ports: !reset []
    networks: {{ front: {{ aliases: [{DOMAIN}] }} }}
  grafana:
    ports: !reset []
"""

pytestmark = [
    pytest.mark.skipif(IMAGE is None, reason="needs Docker, and an image: docker build -t NAME . and CSCI_IMAGE=NAME"),
    pytest.mark.timeout(600),
]


class Deployment:
    def __init__(self, directory: Path) -> None:
        assert IMAGE is not None
        self.directory = directory / "deploy"
        shutil.copytree(DEPLOY, self.directory)
        (self.directory / ".env").write_text(f"DOMAIN={DOMAIN}\n")
        (self.directory / "compose.override.yaml").write_text(OVERRIDE)
        (self.directory / "backups").mkdir()
        # As root, which the user who runs the tests may not be.
        self.docker(
            "run", "--rm", "--user=0", "--entrypoint=chown", f"-v={self.directory}/backups:/b", IMAGE, "10001", "/b"
        )

    def docker(self, *arguments: str, seconds: float = 300) -> str:
        done = subprocess.run(
            ["docker", *arguments], cwd=self.directory, capture_output=True, text=True, timeout=seconds, check=False
        )
        assert done.returncode == 0, f"docker {' '.join(arguments)}\n{done.stdout}\n{done.stderr}"
        return done.stdout

    def compose(self, *arguments: str) -> str:
        return self.docker("compose", "--profile", "monitoring", *arguments)

    def volunteer(self, name: str) -> str:
        """Somebody else, with the same image, who only knows the address."""
        certificate = self.directory / "root.crt"
        assert IMAGE is not None
        return self.docker(
            *("run", "--rm", "--network=csci_front", f"-v={certificate}:/root.crt:ro", "-e=SSL_CERT_FILE=/root.crt"),
            *(IMAGE, "work", f"https://{DOMAIN}", "--until-idle", "--cores=1", f"--name={name}"),
        )


@pytest.fixture(scope="module")
def deployed(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Deployment]:
    """Everything that the first lines of compose.yaml tell an operator to do."""
    deployment = Deployment(tmp_path_factory.mktemp("compose"))
    init = ("hub", "init", "/data/hub", "--name", "My project")
    try:
        deployment.compose("run", "--rm", "hub", *init, "--trusted-proxy", "172.30.0.0/24", "--proxy-sends-files")
        deployment.compose("up", "--detach", "--wait", "--wait-timeout", "120")
        authority = "caddy:/data/caddy/pki/authorities/local/root.crt"
        eventually(lambda: deployment.compose("cp", authority, "root.crt"))
        (deployment.directory / "root.crt").chmod(0o644)
        yield deployment
        print(deployment.compose("logs", "--no-color", "hub", "backup", "caddy")[-5000:])
    finally:
        deployment.compose("down", "--volumes", "--timeout", "20")


def eventually(attempt: Callable[[], object], seconds: float = 90) -> None:
    """Containers need a while, and say so by failing."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            attempt()
            return
        except AssertionError:
            if time.monotonic() > deadline:
                raise
        time.sleep(1)


def test_a_computation(deployed: Deployment) -> None:
    graph = deployed.compose("exec", "-T", "hub", "python", "-c", GRAPH).strip()
    here = ("--hub", "http://127.0.0.1:8765")
    deployed.compose("exec", "-T", "hub", "csci", "submit", graph, "-p", "limit=1e6", "--yes", *here)
    for name in ("Ada", "Bob"):
        deployed.volunteer(name)
    eventually(
        lambda: _assert_in("primes-1  succeeded", deployed.compose("exec", "-T", "hub", "csci", "status", *here))
    )
    stats = json.loads(ask(deployed, "http://hub:8765/v1/stats"))
    assert stats["volunteers"]["total"] == 2


def test_caddy_sees_the_files_and_nothing_else(deployed: Deployment) -> None:
    seen = deployed.compose("exec", "-T", "caddy", "ls", "/srv", "/srv/csci-files").split()
    assert "csci-files" in seen and "e3" in seen
    assert not {"hub.pem", "hub.db", "hub.toml", "config"} & set(seen)
    written = "touch /srv/csci-files/x 2>/dev/null && echo written || echo refused"
    assert deployed.compose("exec", "-T", "caddy", "sh", "-c", written) == "refused\n"


def test_the_operator_sees_it_in_prometheus_and_grafana(deployed: Deployment) -> None:
    def is_watched() -> None:
        targets = json.loads(ask(deployed, "http://127.0.0.1:9090/api/v1/targets"))["data"]["activeTargets"]
        assert [target["health"] for target in targets] == ["up"]

    eventually(is_watched)
    rules = json.loads(ask(deployed, "http://127.0.0.1:9090/api/v1/rules"))["data"]["groups"][0]["rules"]
    assert len(rules) >= 8
    assert {rule["health"] for rule in rules} <= {"ok", "unknown"}
    board = json.loads(ask(deployed, "http://grafana:3000/api/dashboards/uid/csci-hub"))
    assert len(board["dashboard"]["panels"]) > 10


def ask(deployed: Deployment, url: str) -> str:
    """From inside, where the operator's own programs are."""
    return deployed.compose("exec", "-T", "prometheus", "wget", "-qO-", url)


def _assert_in(what: str, text: str) -> None:
    assert what in text


def test_there_is_a_backup_and_it_can_be_restored(deployed: Deployment) -> None:
    def made() -> None:
        assert "Read again and found complete" in deployed.compose("logs", "--no-color", "backup")

    eventually(made)
    restore = ("run", "--rm", "--entrypoint=sh", "backup", "-c")
    told = deployed.compose(*restore, "csci hub restore /backups/csci-*.tar /tmp/restored && ls /tmp/restored")
    assert "Restored the hub ed25519:" in told
    assert "hub.pem" in told


def test_messages_are_for_programs_and_name_nobody(deployed: Deployment) -> None:
    lines = deployed.compose("logs", "--no-log-prefix", "--no-color", "hub").splitlines()
    assert json.loads(lines[0])["message"] == "My project is open"
    for line in lines:
        assert "172.30.0." not in json.dumps({**json.loads(line), "proxies": ""})


def test_it_ends_in_an_orderly_way(deployed: Deployment) -> None:
    deployed.compose("stop", "hub")
    last = deployed.compose("logs", "--no-log-prefix", "--no-color", "hub").splitlines()[-1]
    assert json.loads(last)["message"] == "stopped"
