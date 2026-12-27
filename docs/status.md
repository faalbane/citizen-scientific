# Where the project stands

*As of 27 December 2026. Whoever finishes or finds something on this page changes it in the same commit.*

Version 0.1.0 is complete and on `main`. It is **not released**: there is no tag, no package on PyPI and no public hub, and nobody
but its authors has used it yet. A [recording of the demo's dashboard](https://faalbane.github.io/citizen-scientific/) is all that is
online.

## What there is

| Part | State |
|---|---|
| Runtime and sandbox | kernels in C, Rust, Go and plain Python, the same results bit for bit on Intel and ARM, Linux, macOS and Windows |
| Hub, referee, audits, public log, dashboard | complete for this version |
| Volunteer harness | complete, but the second wall around the sandbox exists only on Linux |
| `csci verify` | complete, works from one file and without the hub |
| Examples | primes, folding, ising and pi-digits, each compared with results that others have published |
| Operating a hub | container image, compose file with automatic certificates, systemd unit, backup and restore |

## What has been checked, and how

* **All tests on every push**, about 2,270 of them, on Linux with Intel and ARM processors, macOS and Windows, with Python 3.11,
  3.13 and 3.14, and with the oldest versions of the libraries that are allowed:
  [the latest runs](https://github.com/faalbane/citizen-scientific/actions/workflows/ci.yml).
* **A hostile simulation.** `tests/hub/test_simulation.py` plays random hubs full of cheats, crashes and failures of the hub's own
  computer against invariants: 40 different ones with every run of the tests, and 600 more for this version.
* **Adversarial reviews.** In two rounds, reviewers who had not written the code attacked the hub, the evidence, the runtime and the
  harness, wrote a second verifier from the protocol page alone, and tried to use csci as scientists, volunteers and operators.
  Everything they found is fixed, with a test that fails without the fix, or listed below.
* **By hand, some time before the last changes**: hub and volunteers in containers, the compose file with a certificate authority of
  our own, the systemd unit.

## What nobody has checked

* The fixes that followed the last review, from commit `9addcc1` on. Their author tested them; nobody else has attacked them.
* Real volunteers, for days, over the internet. One hub has handled graphs of 40,000 tasks and the load below, but only from simulated
  volunteers on the same computer.
* The compose file with a real domain, and the release workflow, which has never run.
* The dashboard in Firefox and Safari. It was only seen in Chromium.
* Whether the names `csci` and `citizen-scientific` are free on PyPI.

## How far one hub reaches

Measured on 27 December 2026 with four cores, `tools/load_hub.py` and the simulation of the hub. The walls, in the order in which a
growing project meets them:

| Wall | Measured | Which means |
|---|---|---|
| The hub's own checking | the referee computes 0.07 of a task for every task with `quorum(2)` among volunteers with a record | one core of the hub for about 28 cores of volunteers, fewer while most of them are new |
| Signs of life | about 390 per second; every running task sends one every 20 seconds | about 7,500 tasks running at once, if the hub did nothing else |
| Results | about 95 per second | about 8 million a day, or 4 million tasks with `quorum(2)` |
| Requests from one network | 50 per second, a limit we chose | about 1,000 tasks running at once behind one address, such as that of a university |

The web server uses one core, however many there are. So today one server is enough for hundreds of volunteers, perhaps for a few
thousand with enough cores for the referee, and not for Folding@home.

## Known limits, left as they are for now

* The [trust model](trust-model.md) says what a patient ring of volunteers can do. That is the most important one.
* On macOS and Windows, a kernel that is expensive to compile can take more memory than the volunteer allowed.
* A kernel that imports a WASI function with a `v128` parameter ends the sandbox process. That is safe, but it counts as an error of
  the computer, so the scientist does not learn what is wrong with the kernel.
* If a hub accepts connections and then says nothing, pressing Ctrl-C twice can take more than a minute. A third time ends the harness
  at once.
* If somebody pauses the harness in the first moments of a task and then kills it by force, one paused process stays behind. It takes
  about 40 MB and no processor time.
* A large kernel, such as one written in Go, takes half a minute to compile the first time, and 1 GiB of memory.

## What comes next

In this order, unless something turns up that matters more:

1. **Have somebody attack the last fixes**: how tasks are dealt and limited (`_allowance` and `lease` in `hub/core.py`), what the
   referee does when it is idle (`hub/decisions.py`), how the harness sets aside disk space and memory (`worker/disk.py`,
   `worker/agent.py`), and the separate process that compiles large kernels (`runtime/sandbox.py`).
2. **Release 0.1.0**, as described in [CONTRIBUTING.md](../CONTRIBUTING.md#releasing). The owner of the repository has to check the
   name on PyPI, name the release workflow there as a trusted publisher, and create the environment `pypi` on GitHub.
3. **A public hub with a computation that somebody needs.** It takes a server that is always on and a domain, see
   [Running a hub](operating-a-hub.md). The first real volunteers will find what simulated ones cannot.
4. **A second wall on macOS and Windows.** Volunteers there depend on WebAssembly alone.
5. **Move the walls of [one hub](#how-far-one-hub-reaches)**, in their order. First a referee that runs on several computers, because
   checking grows with the project. Then one sign of life for each volunteer instead of each task, and less often for long tasks,
   which is a small change to the protocol and therefore better made before the first release. More web servers for one hub, or many
   hubs, come after that.

Ideas that nobody has decided on: other hubs or independent witnesses that sign the log as well, a second implementation of
`csci verify` in another language, and a harness with a window for people who do not use a terminal.
