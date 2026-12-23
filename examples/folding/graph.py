"""Search for low-energy folds of a protein in the two-dimensional HP model.

Good folds are hard to find and easy to check. So every random seed is a search for one volunteer, and a small checker
kernel decides whether the fold that comes back is real.

A bigger protein, with longer searches::

    csci run examples/folding/graph.py -p sequence=PPHPPHHPPHHPPPPPHHHHHHHHHHPPPPPPHHPPHHPPHPPHHHHH -p sweeps=1e5
"""

from __future__ import annotations

from pathlib import Path

from csci import Graph, Limits, certificate, quorum

KERNELS = Path(__file__).parent / "kernels"


def graph(sequence: str = "HPHPPHHPHPPHPHHPPHPH", seeds: int = 12, sweeps: int = 1000) -> Graph:
    """Look for a good fold of ``sequence`` once for each of ``seeds`` seeds, and pick the best.

    The default protein is a common benchmark. Its lowest possible energy is -9.
    """
    if not 2 <= len(sequence) <= 250 or not set(sequence) <= {"H", "P"}:
        raise ValueError("sequence must be 2 to 250 letters, each H or P")
    if not 1 <= seeds <= 10_000 or sweeps < 1:  # "best" reads every fold, and a task can have 10,000 files at most
        raise ValueError("seeds must be from 1 to 10000, and sweeps at least 1")

    g = Graph(
        "folding",
        title=f"Folding a protein of {len(sequence)} residues in the HP model",
        description=(
            "Folds a simplified protein, a chain of hydrophobic (H) and polar (P) residues on a square lattice, so "
            f"that as many H as possible end up side by side. The protein is {sequence}."
        ),
        license="MIT",
    )
    fold = g.kernel("fold", KERNELS / "fold.wasm")
    check = g.kernel("check", KERNELS / "check.wasm")
    best = g.kernel("best", KERNELS / "best.wasm")

    # In every sweep a search tries one move per residue, at about 400 instructions each. Allowing ten times as many,
    # plus some to get going, stops a runaway kernel but never an honest search.
    cost = 400 * len(sequence) * sweeps
    limits = Limits(fuel=10 * cost + 10**8, memory_bytes=16 * 2**20)

    # A fold proves its own energy to anybody who runs the checker. One volunteer per seed is therefore enough.
    valid_fold = certificate(check, args=[sequence], outputs=["out/fold.txt"])
    folds = [
        g.task(f"fold-{seed}", fold, args=[sequence, seed, sweeps], limits=limits, verify=valid_fold)
        for seed in range(seeds)
    ]

    # Comparing the folds is quick and has only one right result, so here two volunteers have to agree on it.
    files = {f"in/{task.id}.txt": task.out("fold.txt") for task in folds}
    g.task("best", best, files=files, verify=quorum(2))
    return g
