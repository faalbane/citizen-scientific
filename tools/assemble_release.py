"""Build what a release consists of, once, so that everybody gets the files that were tested.

    python tools/assemble_release.py release

fills that directory with the wheel, the source archive, the versions of other packages with which this version was tested,
a software bill of materials, both installers, and the checksums of all that. ``--serve`` then offers the directory to the
installers, in place of GitHub: CSCI_DOWNLOAD=http://127.0.0.1:8000 sh release/install.sh
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).parents[1]


def uv(*arguments: str) -> None:
    subprocess.run(["uv", *arguments], check=True, cwd=ROOT, stdout=subprocess.DEVNULL)


def assemble(target: Path) -> None:
    if target.exists() and any(target.iterdir()):
        raise SystemExit(f"{target} is not empty")
    target.mkdir(parents=True, exist_ok=True)
    uv(
        "build", "--quiet", "--out-dir", str(target)
    )  # the wheel is built from the source archive, so that one works as well
    locked = ("export", "--quiet", "--locked", "--no-dev", "--all-extras")
    versions = ("--no-emit-project", "--no-hashes", "--no-annotate", "--no-header", "--format", "requirements.txt")
    uv(*locked, *versions, "--output-file", str(target / "constraints.txt"))
    uv(*locked, "--format", "cyclonedx1.5", "--output-file", str(target / "sbom.cdx.json"))
    for installer in sorted((ROOT / "install").iterdir()):
        shutil.copy(installer, target)
    (target / ".gitignore").unlink(missing_ok=True)  # uv makes one
    lines = [f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n" for file in sorted(target.iterdir())]
    (target / "SHA256SUMS").write_text("".join(lines), encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--serve", type=int, metavar="PORT", help="offer what is there already on this port of this computer"
    )
    args = parser.parse_args()
    if args.serve is None:
        assemble(args.directory.resolve())
        return
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(args.directory))
    http.server.ThreadingHTTPServer(("127.0.0.1", args.serve), handler).serve_forever()


if __name__ == "__main__":
    main()
