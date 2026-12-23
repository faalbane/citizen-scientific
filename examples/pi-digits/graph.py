"""Hexadecimal digits of pi from any position on. The kernels are plain Python scripts.

$ csci run examples/pi-digits/graph.py -p start=1000000 -p digits=64
"""

from pathlib import Path

from csci import Graph, Limits, quorum
from csci.python import PythonKernel

KERNELS = Path(__file__).parent / "kernels"
OVERLAP = 8  # digits that neighbouring blocks both compute; wrong ones would agree by chance once in 16**8 times


def graph(start: int = 1, blocks: int = 2, digits: int = 128) -> Graph:
    """Compute ``blocks`` blocks of ``digits`` digits. Position 1 is the first digit after the point."""
    if start < 0 or blocks < 1 or digits < 1:
        raise ValueError("start must be at least 0, blocks and digits at least 1")

    g = Graph(
        "pi-digits",
        title=f"{blocks * digits:,} hexadecimal digits of pi from position {start:,} on",
        description="Finds digits in the middle of pi with the formula of Bailey, Borwein and Plouffe.",
        license="MIT",
    )
    python = PythonKernel(g)

    parts = []
    # One block more than asked for, so that the last one, too, has a neighbour to confirm its final digits.
    for position in range(start, start + (blocks + 1) * digits, digits):
        # Each term of the sum takes 100,000 to 200,000 instructions, plus about 100 for every digit in the block. This
        # limit leaves some room and still stops a script that hangs.
        fuel = 10**10 + (position + digits) * (500_000 + 500 * digits)
        part = python.task(
            f"digits-{position}",
            KERNELS / "digits.py",
            args=[position, digits + OVERLAP],
            limits=Limits(fuel=fuel, memory_bytes=64 * 2**20),
            verify=quorum(2),
        )
        parts.append(part)

    python.task(
        "join",
        KERNELS / "join.py",
        files={f"in/{part.id}.txt": part.out("digits.txt") for part in parts},
        verify=quorum(2),
    )
    return g
