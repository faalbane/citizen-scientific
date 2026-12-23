# Trust model

What a csci result rests on, who could cheat, what happens when they do, and what is left to trust.

## The short version

Running a task is a pure function: the same kernel, arguments and inputs give the same output on every computer, bit for
bit. That one property carries everything else.

* Two different answers to the same task prove that somebody is wrong. The hub runs the task itself to find out who.
* Anybody can repeat any task later and compare. `csci verify` does that from a single file, without the hub.
* What has not been repeated rests on signatures, and signatures only show that someone vouched for a result.

So the honest promise is: **every result can be checked by anyone, without trusting the volunteers or the hub.** Until
somebody checks, it is well-supported but not proven, and csci tells you which is which.

## What a result can rest on

`csci verify` puts every task into one of these groups. Only the first two depend on nobody but you.

| Level | What happened | Who you trust |
|---|---|---|
| recomputed | your computer ran the task and got the recorded outcome | your computer and the csci runtime |
| rechecked | your computer ran the task's checker on the recorded result | the same, plus the checker being correct |
| signed | enough volunteers signed the outcome | that at least one of them was honest |
| hub only | the hub decided alone | the hub |

A hub can create as many volunteers as it likes, because a volunteer is just a key. That is why "signed" is never called
proven, however many signatures there are.

And one thing is outside csci altogether: whether the kernel is the right program. If it has a bug, every honest computer
reproduces the bug.

## How the hub decides

Every task has a *verification policy*, chosen by the scientist.

**Quorum.** Several volunteers run the task. Right for claims about work: "there is no counterexample in this range".

**Certificate.** One volunteer runs the task and a small checker kernel validates the result. Right for claims about a
result that is hard to find and easy to check: "here is a fold with energy -9". Half the computing of a quorum, and anybody
can check the result in seconds.

Then these rules apply:

1. **Any disagreement goes to the referee.** The referee is the hub's own computer running the task in the same sandbox.
   There is no counting of votes against each other: with deterministic tasks a majority of liars is still wrong.
2. **Agreement counts in full only between independent volunteers with a history.** They must come from different networks,
   have at least three accepted results since their last wrong one (or be approved by the operator), and answer while
   their lease is alive. Anything less is checked by the referee first, or needs an extra vote and is checked afterwards.
3. **Failures always go to the referee.** Claiming that a task crashed takes no computing.
4. **So do tasks whose answer is already public.** Agreeing with a published answer shows only that somebody can read.
5. **Accepted results are audited at random**, after the votes are in. The probability starts at 100 % for newcomers and
   falls towards 5 % as they accumulate accepted results. It is high whenever only a few tasks were on offer, because that
   is when two colluding volunteers are likely to be handed the same one. An idle referee audits more.
6. **Volunteers cannot make a task fail.** Errors, timeouts and nonsense only make the referee look sooner.

When an accepted result turns out to be wrong, the hub writes a retraction to the public log, records the right result, and
recomputes what depended on it. A finished run is marked *retracted*. Volunteers who returned the same wrong answer as
somebody else are suspended, since hardware faults do not agree with each other, and every result that depended on them is
audited again, which exposes whoever else signed with them. A single wrong answer costs a volunteer only their standing:
memory errors happen.

If the hub overrules more than ten volunteers in a day, it stops and asks its operator. So many "liars" at once are more
likely a compiler bug on one kind of processor.

## How likely is a false result?

Suppose colluding volunteers do a share *f* of all work, honestly except when they are handed all *k* copies of the same
task. For *n* tasks, the chance that this happens at least once is 1 - (1 - f^k)^n:

| tasks | quorum | f = 1 % | f = 2 % | f = 5 % | f = 10 % |
|---:|---:|---:|---:|---:|---:|
| 100 | 2 | 1 % | 4 % | 22 % | 63 % |
| 1,000 | 2 | 10 % | 33 % | 92 % | 100 % |
| 10,000 | 2 | 63 % | 98 % | 100 % | 100 % |
| 100 | 3 | 0 % | 0 % | 1 % | 10 % |
| 1,000 | 3 | 0 % | 1 % | 12 % | 63 % |
| 10,000 | 3 | 1 % | 8 % | 71 % | 100 % |

A quorum of two protects a task well and a large computation poorly. Audits are what makes lying a bad plan: one that hits
exposes the pair and everything they ever vouched for. Lying five times survives 5 % audits with probability 77 %, twenty
times with 36 %, sixty times with 5 %. But somebody who lies exactly once, about a task chosen by luck, gets away with it
19 times out of 20 unless more is audited.

What to do about it:

* use `quorum(3)` for large computations and for claims that nothing exists;
* give the referee more cores, or let it work through the results after a run: the run page shows how many were audited;
* for anything that matters, run `csci verify --replay all`. That is the only check that does not involve probabilities.

A quorum is also worth nothing if the answer can be guessed. A search that finds nothing gives the same output for every
range, so a volunteer could skip the work and say "nothing". Kernels should fold every case they examine into a checksum
and print it with the result. `csci run` warns when different tasks produce identical results.

## What a certificate shows

That the result is valid. Not that nothing better exists, and not that anybody looked very hard. Volunteers sign that they
ran the kernel as given, and audits hold them to it, because otherwise the laziest valid answer would win every task: a
straight line is a perfectly valid protein fold.

Checkers receive a fresh random challenge each time they run, after the claim is fixed. A checker that samples can use it,
and nobody can search in advance for a false claim that happens to pass.

## The log

Every submission, acceptance, audit and retraction becomes an entry in an append-only log: a Merkle tree as used for web
certificates, with a signed checkpoint. Submissions are logged before any result exists, so nobody can later present only
the computations that worked out.

Every volunteer's harness remembers the last checkpoint it saw and accepts a new one only with proof that it extends the
old. It also signs its view of the log into every result. A hub that rewrites history, or shows different histories to
different people, is contradicted by its own volunteers.

With every checkpoint, the hub also signs the list of all retractions. A bundle cannot leave out one that is on it. A hub could keep
one off the list, but then it has signed something that its own log refutes, for everybody who reads all of it.

## Protecting volunteers

Kernels come from strangers. They run as WebAssembly, in a separate process at the lowest priority, with an in-memory file
system, a virtual clock and no network. On Linux that process also gives up, before it looks at the kernel, every right to
open files, create sockets, start programs or signal other processes (Landlock and seccomp). It never sees the volunteer's
key. The volunteer sets the limits for memory, disk, processor cores and time.

On macOS and Windows, WebAssembly is the only barrier in this version, and `csci work` says so before it starts.

A hub learns a volunteer's public key, chosen name, kind of system (such as `linux-x86_64`) and, like any web server, the IP
address, of which it keeps only a keyed hash of the network part. Results are public and permanent, together with the key
that signed them.

## What is not covered

* **A bug in the runtime that breaks determinism or the sandbox.** The engine is
  [wasmtime](https://wasmtime.dev), pinned to one version. Every harness checks itself against a reference computation before
  it starts working.
* **Confidentiality.** Everything submitted to a hub is public.
* **An attacker with most of the computing power.** See the table above.
* **Attacks that only cost the hub time**, such as floods of requests, beyond simple limits. Newcomers share a limited
  number of places, so floods of fake volunteers cannot keep established ones from working.
* **Losing the hub's data.** Volunteers take a log that got shorter for tampering, rightly. After a real loss, start a new
  hub. Exported bundles stay valid.
