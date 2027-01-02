"""Which of GitHub's computers take part in the public test, and who on them misbehaves.

    python3 tools/scale_plan.py --linux 5 --arm 5 --macos 4 --windows 3 --liars 4 --vanishing 3 >> "$GITHUB_OUTPUT"

Needs nothing but Python, because it runs before anything is installed. See .github/workflows/scale-test.yml.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from itertools import zip_longest

KINDS = {
    "linux": "ubuntu-24.04",
    "arm": "ubuntu-24.04-arm",
    "macos": "macos-15",
    "intel_macos": "macos-15-intel",
    "windows": "windows-2025",
}
MOST = 19  # GitHub runs 20 jobs of a free account at the same time, and one of them is the hub
MOST_MACOS = 5
MOST_LIARS = 8  # after ten volunteers with a good record are overruled within a day, a hub stops and asks its operator


def plan(wanted: dict[str, int], liars: int, vanishing: int) -> list[dict[str, object]]:
    """One entry for every computer. The kinds take turns, so that those who misbehave are not all of one kind."""
    if sum(wanted.values()) > MOST or wanted["macos"] + wanted["intel_macos"] > MOST_MACOS:
        raise SystemExit(
            f"GitHub offers {MOST} computers at a time besides the hub's, and {MOST_MACOS} of them with macOS"
        )
    if sum(wanted.values()) < 2:
        raise SystemExit("every result needs two volunteers, so there have to be two computers")
    if not 0 <= liars <= min(MOST_LIARS, sum(wanted.values())) or not 0 <= vanishing <= sum(wanted.values()):
        raise SystemExit(f"at most one liar and one vanishing volunteer for each computer, and {MOST_LIARS} liars")
    names = [[(kind, number) for number in range(1, count + 1)] for kind, count in wanted.items()]
    turns = [computer for turn in zip_longest(*names) for computer in turn if computer is not None]
    return [
        {
            "name": f"{kind.replace('_', '-')}-{number}",
            "os": KINDS[kind],
            "number": position,
            "liar": position < liars,
            # From the other end, so that hardly any computer has both.
            "vanishing": position >= len(turns) - vanishing,
        }
        for position, (kind, number) in enumerate(turns)
    ]


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for kind, system in KINDS.items():
        parser.add_argument(f"--{kind.replace('_', '-')}", type=int, default=0, help=f"computers with {system}")
    parser.add_argument("--liars", type=int, default=0, help="volunteers who lie")
    parser.add_argument("--vanishing", type=int, default=0, help="volunteers who disappear for a while")
    args = parser.parse_args(argv)
    computers = plan({kind: getattr(args, kind) for kind in KINDS}, args.liars, args.vanishing)
    print(f"matrix={json.dumps({'include': computers})}")
    print(f"expect={len(computers) + args.liars + args.vanishing}")


if __name__ == "__main__":
    main()
