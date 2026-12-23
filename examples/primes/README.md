# Primes, twin primes and record gaps

How many primes are there below a hundred million? How many of them are twins, pairs like 11 and 13 that differ by 2?
And where are the record gaps, the places where the next prime is further away than it ever was before?

Nobody has proved that twin primes go on for ever, or knows how fast the record gaps grow. Tables like the one below are
how conjectures about both are tested. There are cleverer ways to count primes alone, but nobody has found a way to count
twins, or to be sure that a gap is a record, without searching the whole range. So this is an exhaustive search: work
that many computers can share, but that somebody has to do.

## How it works

```mermaid
graph LR
    a["sieve-0<br>0 to 6.25 million"] --> m0["merge-1-0"]
    b["sieve-1 ... sieve-7"] --> m0
    c["sieve-8 ... sieve-14"] --> m1["merge-1-1"]
    d["sieve-15<br>93.75 to 100 million"] --> m1
    m0 --> total
    m1 --> total
```

Each `sieve` task finds the primes in one segment of the range with a sieve of Eratosthenes and prints a summary. `merge`
tasks join the summaries of neighbouring segments, in as many rounds as it takes.

The delicate part is what the cuts separate. A twin pair can straddle a border, and a gap can reach across several
segments if those in between contain no prime. So a summary includes the first and the last prime of its segment, from
which `merge` restores what was cut. It prints, byte for byte, what `sieve` would have printed for all its segments at
once. Neither the number of segments nor the shape of the tree can therefore change the answer, and the tests check this
for random cuts and for segments of a single number. Segments that are not neighbours are refused, so a hole or an
overlap is an error and not a slightly wrong number, and the first line of the result says which range it covers.

## What is verified, and what that means

Every task has the policy `quorum(2)`: its result counts once two volunteers have independently returned the same outcome,
bit for bit, down to the number of instructions executed.

- This is good evidence that the program really went through the whole range. Whoever skips the work has nothing that
  would match the other result.
- It does not help against two volunteers who agree to return the same false result.
- It does not show that the program is right, because every computer repeats the same bug faithfully. The source code, the
  tests and the published values below are there for that.

No cheaper check is known. Confirming that the prime after 47326693 is 220 further on takes a moment. Confirming that no
earlier gap is as wide takes a search of everything before it. When the claim is about what was *not* found, the search
has to be repeated. The [folding example](../folding) shows the opposite case.

## Run it

    csci run examples/primes/graph.py

| parameter  | default   | meaning                                                     |
| ---------- | --------- | ----------------------------------------------------------- |
| `limit`    | 100000000 | search all numbers below this, which can be at most 10^16   |
| `segments` | 16        | number of `sieve` tasks                                     |
| `fan_in`   | 8         | how many summaries one `merge` task joins, at least 2       |

The defaults take about 5 seconds of CPU time. To go further, raise the limit and the number of segments together:

    csci run examples/primes/graph.py -p limit=1e10 -p segments=100
    csci submit examples/primes/graph.py -p limit=1e12 -p segments=100

The first of these took 48 seconds. The second, handed to a hub and computed twice, comes to less than two hours in
pieces of half a minute.

The kernels are ordinary C programs, so `cc sieve.c -o sieve && ./sieve 0 100` works too. To see that the `.wasm` files
come from this source, build them again with `csci kernel build sieve.c -o sieve.wasm` and compare.

## Expected output

With the default parameters the last task, `total`, prints:

```
range 0 100000000
gap 1 after 2
gap 2 after 3
gap 4 after 7
gap 6 after 23
gap 8 after 89
gap 14 after 113
gap 18 after 523
gap 20 after 887
gap 22 after 1129
gap 34 after 1327
gap 36 after 9551
gap 44 after 15683
gap 52 after 19609
gap 72 after 31397
gap 86 after 155921
gap 96 after 360653
gap 112 after 370261
gap 114 after 492113
gap 118 after 1349533
gap 132 after 1357201
gap 148 after 2010733
gap 154 after 4652353
gap 180 after 17051707
gap 210 after 20831323
gap 220 after 47326693
primes 5761455
twins 440312
first 2
last 99999989
```

The first line is the range covered, without its upper end. Each `gap` is wider than all before it, `twins` counts pairs,
and `first` and `last` are the smallest and the largest prime.

## Published values to compare with

| below | primes      | twin pairs | widest gap             |
| ----- | ----------- | ---------- | ---------------------- |
| 10^6  | 78498       | 8169       | 114 after 492113       |
| 10^8  | 5761455     | 440312     | 220 after 47326693     |
| 10^9  | 50847534    | 3424506    | 282 after 436273009    |
| 10^10 | 455052511   | 27412679   | 354 after 4302407359   |
| 10^12 | 37607912018 | 1870585220 | 540 after 738832927927 |

They come from the On-Line Encyclopedia of Integer Sequences: primes from [A006880](https://oeis.org/A006880), twin pairs
from [A007508](https://oeis.org/A007508), record gaps from [A005250](https://oeis.org/A005250) and the primes before them
from [A002386](https://oeis.org/A002386). Running this example has reproduced the rows up to 10^10.
