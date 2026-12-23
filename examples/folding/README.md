# Folding a protein on a lattice

A protein is a chain that folds itself up, largely because its oily parts avoid water. The HP model of Kit Fun Lau and
Ken Dill [1] keeps nothing but that. The chain consists of hydrophobic (H) and polar (P) residues and lies on a square
lattice. Every *contact*, a pair of H side by side that are not neighbours in the chain, lowers the energy by 1. In a
good fold the H are packed into a core.

Even in this toy world it is NP-hard to find the best fold of a given chain [2]. Checking a fold that someone else found
only takes following the chain and counting. Such problems suit volunteer computing well: nobody has to be trusted, and
no search has to be done twice.

## How it works

```mermaid
graph LR
    a["fold-0"] --> ca{check} --> best
    b["fold-1"] --> cb{check} --> best
    c["..."] --> cc{check} --> best
    d["fold-11"] --> cd{check} --> best
```

Each `fold` task has a random seed of its own, searches by simulated annealing with pull moves [3], and returns the best
fold it came across: the sequence, the steps from each residue to the next (Right, Up, Left, Down), and the energy.

    sequence HPHPPHHPHPPHPHHPPHPH
    moves RUULDLULLDRDRDLDRRU
    energy -9

The first step is always R and the first turn U. That way a fold and its rotated or reflected copies all have the same
file. `check` decides whether a file is valid. `best` ranks the valid folds and draws the winner.

## What is verified, and what that means

The `fold` tasks have the policy `certificate(check, ...)`. The checker gets the sequence from the graph, not from the
volunteer. It accepts a file only if the chain visits no site twice, the energy is exactly right, and there is nothing
else in the file. It shares no code with the search and counts contacts by a different method.

An accepted fold proves that **this fold exists and has this energy**, no matter who found it, on which computer, or
whether `fold.c` has bugs. All you have to trust is `check.c`, which you can read and run yourself. For a small protein
you do not even need that: count the contacts in the drawing. An accepted fold does **not** prove

- that there is no better fold,
- or that anybody searched hard, or at all. A straight chain is a valid fold too, with energy 0. Volunteers who skip the
  work can make the final result worse, but never wrong. That is why every fold earns the same credit, and why the
  table below counts folds, not searches. If you need evidence that the searches were done, use `quorum(2)` instead:
  the same seed gives the same fold on every computer.

What `best` claims is that it compared all the folds, so there two volunteers have to agree. It writes the winner to a
file in the format above, which can be checked once more.

## Run it

    csci run examples/folding/graph.py

| parameter  | default                | meaning                                                  |
| ---------- | ---------------------- | -------------------------------------------------------- |
| `sequence` | `HPHPPHHPHPPHPHHPPHPH` | the protein, 2 to 250 letters, each H or P               |
| `seeds`    | 12                     | number of `fold` tasks, up to 10000; seeds start at 0    |
| `sweeps`   | 1000                   | length of a search; one sweep tries one move per residue |

This takes about 6 seconds of CPU time, most of it to start 25 sandboxes. `best` prints:

```
Folds of HPHPPHHPHPPHPHHPPHPH

 energy  folds  different
     -9     10          2
     -8      2          2

The best of them, starting at the bracket. Dotted lines are contacts.

 P---H---P   P---P
 |   :   |   |   |
 P---H...H---H...H
     |   :   :   |
     P---H..(H)--P
         |   :
     P---H...H
     |   :   |
     P---H---P
```

There is nothing better to find. The published optimum for this protein is −9 [4], and the test suite proves it by
trying every fold that could have 9 contacts or more (`tests/examples/test_folding.py`). There are just two of them: the
one above, and the same shape with the chain running the other way.

A chain of 64 residues is a real challenge. The best energy published for this one is −42 [4]. It cannot be beaten: 43
contacts would take a perfect 6 × 7 block of all 42 H, but each of the six H that sit between two P needs a corner, and
a block has only four. Here 7 of 12 searches get to −42 within 13 seconds of CPU time:

    csci run examples/folding/graph.py -p sweeps=2e5 -p sequence=HHHHHHHHHHHHPHPHPPHHPPHHPPHPPHHPPHHPPHPPHHPPHHPPHPHPHHHHHHHHHHHH

```
Folds of HHHHHHHHHHHHPHPHPPHHPPHHPPHPPHHPPHHPPHPPHHPPHHPPHPHPHHHHHHHHHHHH

 energy  folds  different
    -42      7          5
    -41      3          3
    -40      2          2

The best of them, starting at the bracket. Dotted lines are contacts.

         P---P   P---P   P---P
         |   |   |   |   |   |
     P---H...H---H...H---H...H---P
     |   :   :   :   :   :   :   |
 P---H...H---H---H---H---H...H---P
 |   :   |   :   :   :   |   |
 H---H---H..(H)--H---H---H...H---P
 :   :   :   :   :   :   :   :   |
 H---H---H...H---H...H---H...H---P
 |   :   |   |   |   |   |   |
 P---H...H---H...H---H...H...H---P
     |   :   :   :   :   :   :   |
     P---H...H---H...H---H...H---P
         |   |   |   |   |   |
         P---P   P---P   P---P
```

Longer chains need more seeds and longer searches, and that is where volunteers come in. With `sweeps=3e7` a task for
this protein takes about two minutes. If you raise `seeds` later, the hub reuses the folds it already has.

    csci submit examples/folding/graph.py -p seeds=1000 -p sweeps=3e7 -p sequence=...

## References

1. K. F. Lau, K. A. Dill. *A lattice statistical mechanics model of the conformational and sequence spaces of proteins.*
   Macromolecules 22 (1989), 3986–3997.
2. P. Crescenzi, D. Goldman, C. Papadimitriou, A. Piccolboni, M. Yannakakis. *On the complexity of protein folding.*
   Journal of Computational Biology 5 (1998), 423–465.
3. N. Lesh, M. Mitzenmacher, S. Whitesides. *A complete and effective move set for simplified protein folding.* RECOMB
   2003, 188–195.
4. A. Shmygelska, H. H. Hoos. *An ant colony optimisation algorithm for the 2D and 3D hydrophobic polar protein folding
   problem.* BMC Bioinformatics 6 (2005), 30. Table 1, instances S1-1 and S1-8.
