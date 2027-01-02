"""The text of a release on GitHub: what the changelog says about a version, and how to check what was downloaded.

python tools/release_notes.py 0.1.0
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

CHANGELOG = Path(__file__).parents[1] / "CHANGELOG.md"
HOW_TO_CHECK = """
## Installing and checking

Volunteers need one line. On Linux and macOS:

    curl -fsSL https://github.com/faalbane/citizen-scientific/releases/latest/download/install.sh | sh

On Windows:

    powershell -ExecutionPolicy Bypass -c "irm https://github.com/faalbane/citizen-scientific/releases/latest/download/install.ps1 | iex"

Hubs and volunteers can also use the image `ghcr.io/faalbane/citizen-scientific:{version}`.

`SHA256SUMS` has the digests of all files. To check that the project's release workflow made a file from the tagged commit:

    gh attestation verify FILE --repo faalbane/citizen-scientific
"""


def notes(version: str) -> str:
    text = CHANGELOG.read_text(encoding="utf-8")
    found = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", text, re.MULTILINE | re.DOTALL)
    if found is None or not found[1].strip():
        raise SystemExit(f"{CHANGELOG.name} says nothing about version {version}")
    return found[1].strip() + "\n" + HOW_TO_CHECK.replace("{version}", version)


if __name__ == "__main__":
    print(notes(sys.argv[1]), end="")
