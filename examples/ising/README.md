# The Ising model: a phase transition with a known answer

The Ising model is the simplest model of a magnet: spins on a grid, each pointing up or down and each preferring to
agree with its four neighbours. When it is cold nearly all of them do, and the whole lattice is magnetised. When it is
hot they point anywhere. In two dimensions this changes at one sharp temperature, T_c = 2 / ln(1 + √2) ≈ 2.269 J/k_B.
J is the strength of the preference: two neighbours have the energy −J if they agree and +J if they do not.

Few models with a phase transition can be solved exactly, but this one can. On an infinite lattice the magnetisation per
spin is (1 − sinh(2/T)⁻⁴)^(1/8) below T_c and zero above it [1, 2]. This example simulates the model by Monte Carlo and
compares the result with that formula.

```mermaid
graph LR
    a["T1.5000-1, -2, -3"] --> curve
    b["T1.6818-1, -2, -3"] --> curve
    c["…"] --> curve
    d["T3.5000-1, -2, -3"] --> curve
    curve --> out["curve.csv<br>curve.svg"]
```

Each task on the left runs [`ising.c`](kernels/ising.c) at one temperature with a seed of its own. A sweep offers every
spin a flip (Metropolis) and then flips one whole cluster (Wolff [3]), which keeps the simulation efficient near T_c.
The results are sums of integers, which [`curve.c`](kernels/curve.c) merges without loss. The error bars come from the
scatter between runs, because successive sweeps of one run are not independent.

## Run it

    csci run examples/ising/graph.py                          # about 20 seconds of CPU time
    csci run examples/ising/graph.py -p size=64 -p seeds=8    # a larger lattice and smaller errors
    csci submit examples/ising/graph.py -p size=128           # let volunteers do it

The parameters are the `size` of the lattice (32 × 32 spins unless you say otherwise), the number of `temperatures` from
1.5 to 3.5 (12), the number of `seeds` at each of them (3) and of measured `sweeps` in each run (10000). Before measuring,
a run makes a tenth as many sweeps, and at least 200, to forget the ordered state it starts from. The defaults give this
`curve.csv`, digit for digit, on every machine:

    temperature,abs_m,abs_m_stderr,energy,binder,exact_m
    1.5,0.986473,0.000020,-1.950990,0.666613,0.986500
    1.6818,0.972016,0.000057,-1.904172,0.666519,0.972053
    1.8636,0.945677,0.000072,-1.828807,0.666237,0.945823
    2.0455,0.894921,0.000280,-1.710739,0.664958,0.894627
    2.2273,0.743136,0.001140,-1.506183,0.641670,0.739056
    2.4091,0.304182,0.003363,-1.201732,0.319511,0.000000
    2.5909,0.153130,0.000933,-1.034181,0.109397,0.000000
    2.7727,0.109159,0.000429,-0.922135,0.036774,0.000000
    2.9545,0.088216,0.000963,-0.835998,0.022253,0.000000
    3.1364,0.076149,0.000290,-0.765483,0.029346,0.000000
    3.3182,0.067826,0.000061,-0.708107,0.022167,0.000000
    3.5,0.061630,0.000167,-0.660847,0.016826,0.000000

`abs_m` is the average of |m|, the magnetisation per spin whichever way it points, and `abs_m_stderr` its standard
error. `energy` is per site, in units of J. `binder` is the Binder cumulant 1 − ⟨m⁴⟩ / (3⟨m²⟩²), 2/3 in an ordered
magnet and 0 in a disordered one. `exact_m` is the formula above. `curve.svg` is a chart of `abs_m` and `exact_m`.

The two agree up to T = 2.05. From there on the simulation stays higher, and that is no mistake either: only an
infinite lattice loses all of its magnetisation. The excess shrinks as the lattice grows. With `size=64` the last row
reads 0.0309 instead of 0.0616.

## What is verified, and what that means

The only way to check a simulation is to run it again. So every task has the policy `quorum(2)`: its result counts once
two independent volunteers have returned the same outcome, bit for bit. Randomness and floating-point arithmetic do not
get in the way. The random numbers follow from the seed, `exp` and its relatives are compiled into the kernel, and
WebAssembly fixes how the basic operations round, so every task has exactly one right output.

- This is good evidence that the published program was run as written. It does not help against two volunteers who agree
  to return the same false result.
- It does not show that the program is right, because every computer repeats the same bug faithfully. For that, the
  [tests](../../tests/examples/test_ising.py) compare the simulation with an enumeration of all 65536 states of a 4 × 4
  lattice, with the exact magnetisation at T = 2, and with the energy per site of a 32 × 32 lattice at T_c, which is
  −√2 − 0.6224/32 [4].
- It does not make the statistical errors any smaller. With three runs per temperature even the standard errors are
  uncertain by about half, so deviations of two or three of them are nothing unusual.

## References

1. L. Onsager, *Phys. Rev.* **65**, 117 (1944): the model's exact solution.
2. C. N. Yang, *Phys. Rev.* **85**, 808 (1952): its magnetisation.
3. U. Wolff, *Phys. Rev. Lett.* **62**, 361 (1989): the cluster algorithm.
4. A. E. Ferdinand and M. E. Fisher, *Phys. Rev.* **185**, 832 (1969): finite lattices.
