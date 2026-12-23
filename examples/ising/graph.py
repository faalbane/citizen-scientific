"""The magnetisation of a two-dimensional Ising magnet across its phase transition.

Try it on your own machine first::

    csci run examples/ising/graph.py -p size=64 -p seeds=5
"""

from __future__ import annotations

from pathlib import Path

from csci import Graph, Limits, quorum

KERNELS = Path(__file__).parent / "kernels"
COLDEST, HOTTEST = 1.5, 3.5  # in units of J / k_B; the transition is at 2.269


def graph(size: int = 32, temperatures: int = 12, seeds: int = 3, sweeps: int = 10_000) -> Graph:
    """Simulate ``size`` x ``size`` spins at evenly spaced temperatures, ``seeds`` times each for ``sweeps`` sweeps."""
    for name, value, low, high in [
        ("size", size, 3, 512),
        ("temperatures", temperatures, 2, 1000),
        ("seeds", seeds, 2, 999),  # the error is estimated from the scatter between runs, which takes at least two
        ("sweeps", sweeps, 100, 10**9),
    ]:
        if not low <= value <= high:
            raise ValueError(f"{name} must be from {low} to {high}, not {value}")

    g = Graph(
        "ising",
        title=f"Phase transition of a {size} x {size} Ising magnet",
        description="Monte Carlo simulation of the two-dimensional Ising model, compared with its exact solution.",
        license="MIT",
    )
    ising = g.kernel("ising", KERNELS / "ising.wasm")
    curve = g.kernel("curve", KERNELS / "curve.wasm")

    # Simulating is the only way to check a simulation. So every task is computed by two volunteers, and counts only if
    # their results agree in every bit.
    verify = quorum(2)
    # A sweep takes fewer than 300 instructions per spin. Allowing 1000 stops a runaway kernel but never an honest one.
    limits = Limits(fuel=1000 * size**2 * sweeps + 10**9)

    runs = []
    for step in range(temperatures):
        temperature = f"{COLDEST + (HOTTEST - COLDEST) * step / (temperatures - 1):.4f}"
        for run in range(1, seeds + 1):
            # Every run needs a seed of its own, since runs that share random numbers have correlated errors. A seed
            # made from the temperature stays the same when more are added later, so a hub can reuse the old results.
            seed = int(temperature.replace(".", "")) * 1000 + run
            runs.append(
                g.task(
                    f"T{temperature}-{run}",
                    ising,
                    # The magnet starts out fully ordered, and the sweeps before measuring let it forget that. It takes
                    # a few dozen on a small lattice and up to 200 on the largest.
                    args=[size, temperature, seed, max(200, sweeps // 10), sweeps],
                    limits=limits,
                    verify=verify,
                )
            )

    g.task("curve", curve, files={f"in/{run.id}.txt": run.out("run.txt") for run in runs}, verify=verify)
    return g
