# Writing kernels and graphs

A **kernel** is a program. A **task** runs a kernel with certain arguments and files. A **graph** connects tasks: the output
of one is the input of another.

## A first kernel in C

```c
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: sum FROM TO\n");
    return 1;
  }
  long long sum = 0;
  for (long long n = atoll(argv[1]); n < atoll(argv[2]); n++) sum += n * n;
  FILE *out = fopen("/out/sum.txt", "w");
  if (!out || fprintf(out, "%lld\n", sum) < 0 || fclose(out) != 0) return 1;
  return 0;
}
```

```bash
csci kernel build sum.c -o sum.wasm
```

The compiler comes with `pip install 'citizen-scientific[kernels]'`. The same source gives the same file on every computer, so
others can check that your published kernel is your published source.

In Python, a kernel is a script: see `csci.python` and the [pi-digits example](../examples/pi-digits). In Rust, build for
`wasm32-wasip1`; in Go, with `GOOS=wasip1 GOARCH=wasm`.

## A first graph

```python
from pathlib import Path
from csci import Graph, quorum

def graph(limit: int = 1_000_000, parts: int = 10) -> Graph:
    g = Graph("squares", title=f"Sum of squares below {limit:,}")
    kernel = g.kernel("sum", Path(__file__).with_name("sum.wasm"))
    step = limit // parts
    for n in range(parts):
        g.task(f"part-{n}", kernel, args=[n * step, (n + 1) * step], verify=quorum(2))
    return g
```

```bash
csci run graph.py -p limit=1e7
```

`csci run` uses the same sandbox and the same rules as volunteers do. What works here works there, with the same digests.

* `task.out("sum.txt")` is the file the kernel wrote to `/out/sum.txt`, and `task.stdout` what it printed. Use them as
  `files={"in/part.txt": task.out("sum.txt")}` of a later task, which then finds it at `/in/part.txt`.
* Values in `files` can also be a `Path`, `bytes`, or `g.blob(...)` for something many tasks share.
* A task may read at most 10,000 files. Combine more in several steps, as the [primes example](../examples/primes) does.

## Choosing a verification

**`quorum(k)`**: `k` volunteers must get the same result. Use 2 for up to about a hundred tasks, 3 for more, and 3 whenever the
claim is that nothing was found. The [trust model](trust-model.md#how-likely-is-a-false-result) has the numbers.

**`certificate(checker, outputs=[...])`**: one volunteer computes, and a second kernel checks. Use it if checking is much
cheaper than finding. The checker sees the task's input files where the task saw them and the claimed outputs under `/claim`, so
`/out/fold.txt` becomes `/claim/out/fold.txt`. It accepts by exiting with 0. Only the outputs you name count: anything the
checker does not look at could have been made up.

Write checkers as if the claim came from somebody who wants to fool them, because one day it will. Missing files, empty files,
wrong lengths, extra text and huge numbers must all be rejected. Do not share code with the kernel being checked. If the checker
samples, seed it from the environment variable `CSCI_CHALLENGE`, which is different every time.

## Good kernels

* **Prove that you did the work.** If a kernel searches a range and finds nothing, its output is the same for every range, and
  a volunteer could guess it. Fold every case you examine into a checksum and print that too.
* **Say what went wrong.** Exit with a non-zero status and one clear line on standard error. `csci run` and `csci logs` show it.
* **Check every write.** A result that is cut short but marked as successful is the worst kind.
* **Take seeds as arguments.** The runtime's random numbers are reproducible, but an explicit seed can be read off the task.
* **Do not depend on time.** The clock is virtual. A loop that runs "for ten seconds" does something, just not that.

## Sizes

Aim for tasks of five minutes to an hour. Shorter ones spend their time on overhead, longer ones are lost more often when a
volunteer switches off. A task is one thread.

`Limits(fuel=…, memory_bytes=…, output_bytes=…)` are promises to volunteers. The defaults are 10^12 fuel, which is two to
eight minutes on a current laptop, 512 MiB and 16 MiB. `csci run` tells you what a task really used. Limits stop a kernel that goes wrong, so leave some
room: running out of fuel fails the task. Raising fuel or output limits later does not invalidate finished results.

## Before you submit

* Run the graph with small parameters and compare with something you know.
* Remember that kernels, arguments, inputs and results become public and stay public.
* Publish the source of your kernels and link to it: `g.kernel("sum", path, source="https://…")`. Volunteers see the link.
