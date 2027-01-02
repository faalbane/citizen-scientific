# The deterministic runtime

A *unit* is a kernel with its arguments, environment, input files and limits. Running it gives an *outcome*: a status, the
fuel it used and the digests of everything it wrote. The outcome is a pure function of the unit, on every computer.

This page defines that function. Its name is the runtime id, currently `csci-wasi-1+wasmtime-51.0.0`, and every unit carries
it. Any change to anything below needs a new id.

## Kernels

A kernel is a WebAssembly module that

* exports a function `_start` without parameters or results, and its memory as `memory`;
* imports nothing but `wasi_snapshot_preview1`;
* uses WebAssembly 2.0 including SIMD, and extended constant expressions, but not `externref`, threads, relaxed SIMD, 64-bit or
  multiple memories, tail calls, exceptions, garbage collection or function references;
* has at most 16 tables of at most 1,000,000 elements each. Otherwise the outcome is `memory_limit`.

That is what `wasm32-wasip1` toolchains produce. C, Rust, Go and CPython have been tested.

One thing differs from WebAssembly elsewhere: a table keeps the size it starts with. `table.grow` always returns -1, unless it
is asked for nothing. Otherwise the answer would depend on how much memory the computer has left.

## What a kernel sees

| | |
|---|---|
| arguments | `kernel`, then the unit's `args` |
| environment | exactly the unit's `env`, sorted by name |
| standard input | empty |
| standard output, error | captured; not terminals |
| files | the unit's input files, read-only, at their paths; `/out` and `/tmp`, writable |
| clock | starts at 2026-01-01 00:00 UTC and advances one millisecond with every reading; sleeping advances it at once |
| random numbers | block *i* is SHA-256(`csci:random:v1\n` ‖ seed ‖ *i* as 64-bit little-endian), where the seed is a digest of kernel, arguments, environment and files, but not of the limits |
| network, processes, threads | none |

Every file has modification time 0 and an inode number that depends only on the unit. Directories list `.`, `..`, then names
in byte order. There are no links. Names a kernel creates consist of letters, digits and `. _ + - @ =`.

Floating-point results are those of IEEE 754 as WebAssembly prescribes, and every NaN that arithmetic produces is the
canonical one. Mathematical functions such as `sin` are part of the kernel, so they do not vary either.

## Limits

* **Fuel** counts executed WebAssembly instructions, roughly one unit each. Every system call costs 10,000 more, and what it
  has to do costs extra, so that fuel says how long a unit takes:
  * 1,000 for each argument, environment variable, buffer, event or part of a path (`a/b` has two) that is passed or asked for,
    for each directory entry when a listing begins and again when it is returned, and for each directory above the place that a
    directory is moved to;
  * 1 for each byte read or written, including the zeros with which a file is made longer, and 32 for each random byte.

  Running out ends the unit, at the same instruction everywhere.
* **Memory**: growing beyond the limit fails, as documented for `memory.grow`, at the same point everywhere. The whole
  allowance is reserved before the kernel starts, so a computer that is short of memory cannot influence the result.
* **Output**: standard output, standard error and all files the kernel created, including those in `/tmp`. Writing more ends
  the unit. Silently shortened output would be worse. At most 1,024 files may be left in `/out`, with names of up to 1,000
  characters, `out/` included.
* A kernel can have 1,024 descriptors open, including the standard streams and `/`, create 10,000 files and directories, and keep
  listings of 100,000 entries. Trying more is an error it can handle.

## Outcomes

`status` is `ok` if the kernel returned or exited with 0, otherwise `failed`. `reason` is one of

| reason | meaning |
|---|---|
| `exit` | the kernel ended by itself; see `exit_code` |
| `out_of_fuel`, `output_limit` | it hit that limit |
| `memory_limit` | it needs more memory than allowed even to start, or too many or too large tables |
| `trap:…` | it crashed: `unreachable`, `memory_out_of_bounds`, `table_out_of_bounds`, `indirect_call_to_null`, `bad_signature`, `integer_overflow`, `integer_division_by_zero` or `bad_conversion_to_integer` |
| `null_write` | it ended normally but wrote to the first 1,024 bytes of memory |
| `invalid_module`, `bad_import`, `bad_export` | it is not a kernel as described above |
| `missing_output` | it did not produce a file its verification policy names |

`null_write` deserves an explanation. In WebAssembly, address 0 is ordinary memory. A C program that ignores a failed
`malloc` does not crash there. It computes nonsense, and because the nonsense is reproducible, every honest volunteer would
confirm it. Compilers leave the first kilobyte unused, so a kernel that changed it has written through a null pointer.

`fuel` is what was used if the reason is `exit` or `null_write`, the limit if it is `out_of_fuel`, and 0 otherwise.
`outputs` lists `stdout` and `stderr`, and the files below `/out` if the status is `ok`.

## What is not an outcome

Some things say something about a computer and nothing about the unit: its owner's time limit, a killed process, too little
memory, a native stack that is too small for the kernel's recursion. These are *host errors*. They are never signed and never
count as votes. The task goes to somebody else.

## Checking a computer

`csci doctor` runs a reference kernel that exercises floating point, SIMD, integers, memory limits, the file system, the clock
and random numbers, and compares the digest of its outcome with the one every other computer gets. `csci work` does the same
before it asks for a task. The continuous integration runs it on Linux, macOS and Windows, on Intel and ARM processors.

## Isolation

The harness starts one process per unit and talks to it over pipes. That process loads everything it needs, reads the unit,
and then gives up its privileges before it looks at the kernel:

* **Linux**: Landlock forbids opening files and TCP connections; a seccomp filter allows about fifty system calls, for
  memory, threads, clocks and the pipes it already has, and refuses all others, including those that open files, create
  sockets or start programs. Both work without special rights. The process cannot use more memory than the harness has set
  aside for the task, not even to compile the kernel.
* **macOS**: Seatbelt, which also confines the processes of browsers, allows about sixty system calls for the same purposes and
  refuses everything else. None of them can send a message, and that is how a program on a Mac reaches the keychain, the
  clipboard, the screen and nearly everything else. This works without special rights too. The process cannot reserve more
  memory than the harness has set aside for the task, and the harness looks fifty times a second how much it uses, and stops
  it beyond that.
* **Windows**: nothing beyond WebAssembly and the separate process, so far. The kernel's own memory is limited, that of the
  compiler is not.

`csci doctor` says which of these a computer has. If there is none, `csci work` asks for a decision before it starts.

The harness does not trust the answers it gets back: it checks their size and form and recomputes every digest.
