"""Count the primes and twin primes below a limit, and find the record gaps between primes.

To search further than the default, raise the number of segments as well, so that no task gets too long:

    csci run examples/primes/graph.py -p limit=1e9 -p segments=64
"""

from __future__ import annotations

from itertools import pairwise
from math import ceil
from pathlib import Path

from csci import Graph, Limits, Task, quorum

KERNELS = Path(__file__).parent / "kernels"


def cut(total: int, pieces: int) -> list[tuple[int, int]]:
    """Cut [0, total) into neighbouring ranges whose sizes differ by at most one."""
    return list(pairwise(total * i // pieces for i in range(pieces + 1)))


def graph(limit: int = 10**8, segments: int = 16, fan_in: int = 8) -> Graph:
    """Sieve [0, limit) in ``segments`` independent tasks, then merge up to ``fan_in`` summaries at a time."""
    if not 1 <= segments <= limit <= 10**16 or fan_in < 2:
        raise ValueError("the parameters must satisfy 1 <= segments <= limit <= 10^16 and fan_in >= 2")

    g = Graph(
        "primes",
        title=f"Primes, twin primes and record gaps below {limit:,}",
        description=(
            "Finds every prime below the limit with a sieve of Eratosthenes. Reports how many there are, how many "
            "pairs of them are only 2 apart, and where the gap to the next prime is wider than every gap before it."
        ),
        license="MIT",
    )
    sieve = g.kernel("sieve", KERNELS / "sieve.wasm")
    merge = g.kernel("merge", KERNELS / "merge.wasm")

    # "These are the primes in this range, and there are no others" can only be checked by searching the range again. So
    # every task is done by two volunteers, and counts only if their results agree bit for bit.
    verify = quorum(2)
    # Sieving takes about 30 instructions per number, wherever the segment lies, and at most 150 MiB of memory. Merging
    # takes next to nothing. Limits not far above that stop a kernel that hangs, and let small machines take part.
    limits = Limits(fuel=100 * (limit // segments) + 10**10, memory_bytes=150 * 2**20)

    def join(name: str, parts: list[Task]) -> Task:
        files = {f"in/{part.id}": part.stdout for part in parts}
        return g.task(name, merge, args=[f"/{path}" for path in files], files=files, limits=limits, verify=verify)

    parts = [
        g.task(f"sieve-{i}", sieve, args=[lo, hi], limits=limits, verify=verify)
        for i, (lo, hi) in enumerate(cut(limit, segments))
    ]
    level = 0
    while len(parts) > fan_in:
        level += 1
        groups = cut(len(parts), ceil(len(parts) / fan_in))
        parts = [join(f"merge-{level}-{i}", parts[lo:hi]) for i, (lo, hi) in enumerate(groups)]
    join("total", parts)
    return g
