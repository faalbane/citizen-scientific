"""Join overlapping blocks of digits, provided that they agree wherever they overlap.

usage: join.py

Reads every file in /in and writes /out/pi.txt. Each input is one block: the position of its first digit, a space, and
the digits.
"""

import re
import sys
from itertools import pairwise
from pathlib import Path


def read_blocks(folder: Path) -> dict[int, str]:
    """The block in each file of ``folder``, by the position of its first digit."""
    blocks: dict[int, str] = {}
    for path in folder.iterdir():
        block = re.fullmatch("([0-9]+) ([0-9A-F]+)\n", path.read_text())
        if block is None:
            raise ValueError(f"{path} is not a block as digits.py writes it")
        position = int(block[1])
        if position in blocks:
            raise ValueError(f"there are two blocks at position {position}")
        blocks[position] = block[2]
    return blocks


def join(blocks: dict[int, str]) -> str:
    """Put the blocks, given by position, in a row. The last one only confirms the end of the one before it."""
    if len(blocks) < 2:
        raise ValueError("at least two blocks are needed, because the last one is only a check")
    joined = []
    for here, there in pairwise(sorted(blocks)):
        new, repeated = blocks[here][: there - here], blocks[here][there - here :]
        if not repeated:
            raise ValueError(f"the block at position {here} ends before the one at {there} begins")
        again = blocks[there][: len(repeated)]
        if repeated != again:
            raise ValueError(f"from position {there} on, one block has {repeated} and the next one {again}")
        joined.append(new)
    return "".join(joined)


def listing(position: int, digits: str) -> str:
    """64 digits to a line, in groups of 8, each line starting with the position of its first digit."""
    width = len(str(position + len(digits)))
    lines = []
    for start in range(0, len(digits), 64):
        line = digits[start : start + 64]
        groups = [line[i : i + 8] for i in range(0, len(line), 8)]
        lines.append(f"{position + start:{width}}  {' '.join(groups)}\n")
    return "".join(lines)


def main() -> None:
    if len(sys.argv) > 1:
        sys.exit("usage: join.py")
    try:
        blocks = read_blocks(Path("/in"))
        joined = join(blocks)
    except ValueError as error:
        sys.exit(f"cannot join the blocks: {error}")
    Path("/out/pi.txt").write_text(listing(min(blocks), joined))


if __name__ == "__main__":
    main()
