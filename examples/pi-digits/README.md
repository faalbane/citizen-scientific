# Digits from the middle of pi

What is the millionth hexadecimal digit of pi? The obvious way to find out is to compute a million digits and throw all
but one away. In 1995 Simon Plouffe found a formula that leads straight to the place in question. It needs next to no
memory, and since no position depends on another, the work can be spread over any number of computers. With a faster
variant of it, the volunteers of the PiHex project found the quadrillionth bit of pi in 2000.

This is also the example to copy if you would rather write Python than C. Both kernels are plain Python scripts, and
what volunteers run is CPython itself, compiled to WebAssembly. [`csci.python`](../../src/csci/python.py) explains what
such scripts can and cannot do.

## How it works

```mermaid
graph LR
    a["digits-1<br>positions 1 to 136"] --> join
    b["digits-129<br>positions 129 to 264"] --> join
    c["digits-257<br>positions 257 to 392"] --> join
    join --> pi["pi.txt<br>positions 1 to 256"]
```

Position p is the digit worth 16^-p, so 3.243F... has a 3 at position 0 and a 2 at position 1. Each `digits` task
multiplies the formula, a sum of simple fractions, by the power of 16 that moves its first digit right behind the point,
and drops whatever ends up in front of the point from every term before adding it. The arithmetic uses whole numbers
only, and the script keeps track of how far rounding can have moved the sum. If that could change a digit, it starts
again with more precision.

Each block is 8 digits longer than asked for and so repeats the start of the next one. `join` puts the blocks in a row,
or fails if they disagree. The last block is an extra one, only there to confirm the end of the one before it.

## What is verified, and what that means

- **Quorum.** A result counts once two independent volunteers have returned the same outcome, bit for bit. That is good
  evidence that the scripts were really run and nobody altered a digit, unless the two conspired. It does not show that
  the scripts are right, because every computer repeats the same bug faithfully.
- **Overlap.** Neighbouring blocks reach the 8 digits they share through different intermediate results, because they
  use different powers of 16. If the arithmetic goes wrong in one of them, the end of that block is garbled, and garbled
  digits pass for the right ones once in 16^8 (4 billion) times. This does not notice a digit altered in the middle of a
  block; the quorum does.
- **Known digits.** A mistake that all blocks share, such as a wrong term in the formula, goes unnoticed: they agree on
  the digits of some other number. The same is true if every block is off by one position. Only digits of pi known from
  elsewhere rule that out; see below.

One link is taken on trust: the interpreter is a ready-made binary of the
[cpython-wasi-build](https://github.com/brettcannon/cpython-wasi-build) project, pinned by its digest but not rebuilt
from source here.

## Run it

    csci run examples/pi-digits/graph.py

The first run downloads the interpreter (14 MB) and keeps it. Without a network, set `CSCI_PYTHON_WASI_ZIP` to the path
of a copy. The result is the file `out/pi.txt` of the task `join`:

```
  1  243F6A88 85A308D3 13198A2E 03707344 A4093822 299F31D0 082EFA98 EC4E6C89
 65  452821E6 38D01377 BE5466CF 34E90C6C C0AC29B7 C97C50DD 3F84D5B5 B5470917
129  9216D5D9 8979FB1B D1310BA6 98DFB5AC 2FFD72DB D01ADFB7 B8E1AFED 6A267E96
193  BA7C9045 F12C7F99 24A19947 B3916CF7 0801F2E2 858EFC16 636920D8 71574E69
```

The first time, that takes about 40 seconds of processor time, nearly all of it for compiling the interpreter. The result
of that is kept, and from then on each task takes about a second. Every volunteer's computer goes through the same once, so
Python kernels are best at tasks that run for minutes or hours. `start` sets the first position, `blocks` the number of
blocks and `digits` their length. The work grows with the position; at a million it takes about 15 seconds per task:

    csci run examples/pi-digits/graph.py -p start=1e6 -p digits=64

```
1000000  26C65E52 CB459350 050E4BB1 78F4C67A 0FCF7BF2 7206290F BE70F93B 828CD939
1000064  C475C728 F2FDB0CB 923CF52C 40D631D4 DB2E9834 0AA25A6F 07DB685C 0A9C04F3
```

To go further out, ask volunteers:

    csci submit examples/pi-digits/graph.py -p start=1e7 -p blocks=20

## How we know the answer

- The Blowfish cipher uses the first 8336 digits after the point as its constants, so they can be looked up in its
  source code, where they start with `243F6A88 85A308D3 13198A2E 03707344`.
- D. H. Bailey, [The BBP Algorithm for Pi](https://escholarship.org/content/qt9vs2q4mg/qt9vs2q4mg.pdf) (2006), gives
  `26C65E52CB4593` at position 10^6 and `17AF5863EFED8D` at 10^7.
- `tests/examples/test_pi_digits.py` compares the script with the first 144 of the former, with the digits at 10^6, and
  at random positions up to 3000 with Machin's formula, pi = 16 arctan(1/5) - 4 arctan(1/239).

The formula was published in D. H. Bailey, P. B. Borwein and S. Plouffe, [On the rapid computation of various
polylogarithmic constants](https://www.ams.org/mcom/1997-66-218/S0025-5718-97-00856-9/), Mathematics of Computation 66
(1997), 903-913.