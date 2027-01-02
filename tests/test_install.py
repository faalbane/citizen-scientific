"""The installers, run as a stranger would run them, with a home directory that has nothing in it.

They need a release. ``python tools/assemble_release.py release`` makes one, and with CSCI_RELEASE=release these tests serve
it in place of GitHub. Everything else comes from where it comes from for everybody: PyPI, and uv from its own release.
"""

from __future__ import annotations

import functools
import http.server
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

import csci

RELEASE = os.environ.get("CSCI_RELEASE")
WINDOWS = sys.platform == "win32"
PROGRAM = "csci.exe" if WINDOWS else "csci"
ROOT = Path(__file__).parents[1]

pytestmark = [
    pytest.mark.skipif(RELEASE is None, reason="needs an assembled release, see above"),
    pytest.mark.timeout(600),
]


class Silent(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_: object) -> None:
        pass


class Newcomer:
    """Somebody with a computer on which nothing was ever installed."""

    def __init__(self, directory: Path) -> None:
        self.home, self.release = directory / "home", directory / "release"
        self.programs = self.home / ".local" / "bin"
        self.home.mkdir()
        assert RELEASE is not None
        shutil.copytree(RELEASE, self.release)
        handler = functools.partial(Silent, directory=str(self.release))
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def leave(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def brings_uv(self) -> None:
        """For where GitHub cannot be reached. Everywhere else the installer gets it."""
        found = shutil.which("uv")
        assert found is not None
        self.programs.mkdir(parents=True, exist_ok=True)
        shutil.copy(found, self.programs)

    def _environment(self, **more: str) -> dict[str, str]:
        kept = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "PROCESSOR_ARCHITECTURE")
        proxies = ("HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "NUMBER_OF_PROCESSORS", "PROGRAMFILES")
        environment = {name: os.environ[name] for name in (*kept, *proxies) if name in os.environ}
        if WINDOWS:
            system = os.environ["SYSTEMROOT"]
            path = [rf"{system}\System32", system, rf"{system}\System32\WindowsPowerShell\v1.0"]
            environment |= {"USERPROFILE": str(self.home), "APPDATA": str(self.home / "AppData" / "Roaming")}
            environment |= {"LOCALAPPDATA": str(self.home / "AppData" / "Local")}
        else:
            path = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        environment |= {
            "HOME": str(self.home),
            "PATH": os.pathsep.join(path),
            "CSCI_DOWNLOAD": self.url,
            "UV_NO_CONFIG": "1",
        }
        return environment | more

    def run(self, command: list[str], **more: str) -> subprocess.CompletedProcess[str]:
        environment = self._environment(**more)
        return subprocess.run(
            command, env=environment, cwd=self.home, capture_output=True, text=True, timeout=500, check=False
        )

    def installs(self, **more: str) -> subprocess.CompletedProcess[str]:
        """What the line on the project's page does: the script comes from the release and is run from memory."""
        if WINDOWS:
            line = f"irm {self.url}/install.ps1 | iex; exit $LASTEXITCODE"
            return self.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", line], **more)
        return self.run(["sh", "-c", f"curl -fsSL {self.url}/install.sh | sh"], **more)

    def csci(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return self.run([str(self.programs / PROGRAM), *arguments])


@pytest.fixture
def newcomer(tmp_path: Path) -> Iterator[Newcomer]:
    person = Newcomer(tmp_path)
    yield person
    person.leave()


def says(result: subprocess.CompletedProcess[str]) -> str:
    return f"{result.returncode}\n{result.stdout}\n{result.stderr}"


@pytest.mark.skipif("CI" not in os.environ, reason="gets uv from GitHub, which not everybody can reach")
def test_on_a_computer_that_has_nothing(newcomer: Newcomer) -> None:
    first = newcomer.installs()
    assert first.returncode == 0, says(first)
    assert "Installing uv" in first.stdout
    assert f"Installed csci {csci.__version__} in {newcomer.programs}" in first.stdout
    assert "csci doctor" in first.stdout
    healthy = newcomer.csci("doctor")
    assert healthy.returncode == 0, says(healthy)
    again = newcomer.installs()  # which is how somebody gets a newer version
    assert again.returncode == 0, says(again)
    assert "Installing uv" not in again.stdout
    assert newcomer.csci("--version").stdout == f"csci {csci.__version__}\n"


def test_with_what_a_hub_needs(newcomer: Newcomer) -> None:
    newcomer.brings_uv()
    done = newcomer.installs(CSCI_EXTRAS="hub")
    assert done.returncode == 0, says(done)
    assert newcomer.csci("hub", "init", str(newcomer.home / "hub")).returncode == 0
    nowhere = newcomer.csci("hub", "serve", str(newcomer.home / "hub"), "--host", "203.0.113.7")
    assert "cannot listen on 203.0.113.7" in nowhere.stderr, says(nowhere)


def test_a_file_that_was_changed_on_the_way(newcomer: Newcomer) -> None:
    newcomer.brings_uv()
    assert newcomer.installs().returncode == 0
    for name in (f"citizen_scientific-{csci.__version__}-py3-none-any.whl", "constraints.txt"):
        original = (newcomer.release / name).read_bytes()
        (newcomer.release / name).write_bytes(original + b"\n")
        result = newcomer.installs()
        assert result.returncode != 0, says(result)
        assert (
            f"{name} is not what its publisher says it should be. Nothing was changed." in result.stdout + result.stderr
        )
        (newcomer.release / name).write_bytes(original)
    assert newcomer.csci("--version").returncode == 0, "what was there before still works"


def test_a_place_without_a_release(newcomer: Newcomer) -> None:
    (newcomer.release / "SHA256SUMS").write_text("nothing\n")
    result = newcomer.installs()
    assert result.returncode != 0
    assert f"{newcomer.url} is not a release of csci." in result.stdout + result.stderr
    (newcomer.release / "SHA256SUMS").unlink()
    result = newcomer.installs()
    assert result.returncode != 0
    assert "SHA256SUMS could not be downloaded" in result.stdout + result.stderr
    assert not newcomer.programs.exists()


@pytest.mark.skipif(WINDOWS, reason="a shell script")
def test_half_a_script_does_nothing(newcomer: Newcomer) -> None:
    """A connection can break at any place, and the shell runs whatever has arrived."""
    script = (ROOT / "install" / "install.sh").read_text()
    end = script.rindex("\nmain")
    for cut in range(200, end + 4, 97):
        (newcomer.home / "half.sh").write_text(script[:cut])
        newcomer.run(["sh", "half.sh"])
    assert [path.name for path in newcomer.home.iterdir()] == ["half.sh"]
