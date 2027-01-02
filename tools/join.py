"""Turn a Linux computer into a volunteer of a test that is running. It needs Python and the network, and no rights.

    url=https://raw.githubusercontent.com/faalbane/citizen-scientific/main/tools/join.py
    python3 -c "import urllib.request as u; exec(u.urlopen('$url').read())" https://some-words.trycloudflare.com

Everything goes into one temporary directory, which is deleted at the end: uv, a Python that is new enough, and csci as it is
on GitHub. What comes after the hub's address goes to `csci work`, except for --commit, which says which csci to take. The
volunteer stops by itself when the hub has nothing left to do.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

REPOSITORY = "https://github.com/faalbane/citizen-scientific"
MEMORY_PER_CORE = 600  # MiB
ATTEMPTS = 5


def fetch(url: str) -> bytes:
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=60) as answer:  # noqa: S310 - the addresses are written down here
                return bytes(answer.read())
        except OSError:
            if attempt == ATTEMPTS:
                raise
            time.sleep(2 * attempt)
    raise AssertionError("unreachable")


def find_uv(directory: Path) -> str:
    """The uv of this computer, or its official build from the Python Package Index, compared with the digest given there."""
    if found := shutil.which("uv"):
        return found
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    system = "musllinux" if any(Path("/lib").glob("ld-musl-*")) else "manylinux"
    about = json.loads(fetch("https://pypi.org/pypi/uv/json"))
    for file in about["urls"]:
        if system in file["filename"] and file["filename"].endswith(f"{machine}.whl"):
            data = fetch(file["url"])
            if hashlib.sha256(data).hexdigest() != file["digests"]["sha256"]:
                raise SystemExit("uv arrived damaged")
            program = directory / "uv"
            with zipfile.ZipFile(io.BytesIO(data)) as wheel:
                program.write_bytes(wheel.read(f"uv-{about['info']['version']}.data/scripts/uv"))
            program.chmod(0o755)
            return str(program)
    raise SystemExit(f"there is no uv for {system} on {machine}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("hub", help="the hub's address")
    parser.add_argument(
        "--commit", default="main", help="commit or branch of csci, the same as the hub's (default: main)"
    )
    parser.add_argument("--name", default=f"elsewhere-{secrets.randbelow(10**5):05}", help="name on the dashboard")
    parser.add_argument("--cores", type=int, default=len(os.sched_getaffinity(0)), help="cores to use (default: all)")
    args, others = parser.parse_known_args()
    with tempfile.TemporaryDirectory(prefix="csci-join-") as scratch:
        directory = Path(scratch)
        surroundings = {
            **os.environ,
            "CSCI_HOME": str(directory / "key"),
            "CSCI_CACHE_DIR": str(directory / "cache"),
            "UV_CACHE_DIR": str(directory / "uv-cache"),
            "UV_PYTHON_INSTALL_DIR": str(directory / "python"),
            "PYTHONUNBUFFERED": "1",  # every line when it is written
        }
        package = f"citizen-scientific @ {REPOSITORY}/archive/{args.commit}.tar.gz"
        work = [
            "csci",
            "work",
            args.hub,
            "--name",
            args.name,
            "--cores",
            str(args.cores),
            "--until-idle",
            "--wasm-only",
        ]
        work += ["--memory", f"{args.cores * MEMORY_PER_CORE}MiB", *others]
        try:
            uv = [find_uv(directory), "tool", "run", "--python", "3.13", "--from", package]
            return subprocess.run([*uv, *work], env=surroundings, check=False).returncode
        except KeyboardInterrupt:
            return 130


if __name__ == "__main__":
    sys.exit(main())
