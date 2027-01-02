> **Start here:** Read `README.md` first for project overview, repo map, setup, environment/secret names, CI/CD, and rollback. Do not duplicate `README.md` facts here.

# For agents who work on this repository

Citizen Scientific (`csci`) is volunteer computing whose results anyone can check. Read these first:

* [docs/status.md](docs/status.md): where the project stands, what is known to be missing, and what comes next. **Keep it up to
  date**: whoever finishes or finds something on it changes the page in the same commit.
* [docs/decisions.md](docs/decisions.md): why things are the way they are, including what was tried and rejected.
* [CONTRIBUTING.md](CONTRIBUTING.md): a map of the source code, and what a change needs.
* [docs/trust-model.md](docs/trust-model.md) before you touch `src/csci/hub`, [docs/runtime.md](docs/runtime.md) before you touch
  `src/csci/runtime`, [docs/protocol.md](docs/protocol.md) before you touch anything that is sent, hashed or signed.

## Commands

```bash
uv sync                                                          # everything, including the compiler for kernels
uv run ruff check . && uv run ruff format . && uv run mypy       # style and types, strict
env -u PYTHONUNBUFFERED uv run pytest                            # all tests: about five minutes on four cores
env -u PYTHONUNBUFFERED uv run pytest tests/hub                  # or tests/runtime, tests/net, tests/cli, tests/evidence, …
CSCI_SIM_SEEDS=500 uv run pytest tests/hub/test_simulation.py    # after touching src/csci/hub: random hubs full of cheats
uv run csci demo                                                 # a hub, three honest volunteers and a cheat, for real
uv run python tools/simulate_ring.py --worlds 48                 # the number that the trust model quotes
uv run python tools/load_hub.py work                             # how much one hub takes; also: beat
```

A push to `main` or a pull request runs all tests on Linux, macOS and Windows, on Intel and ARM, which takes about ten minutes.
Another push to the same branch cancels the run before it.

## Rules that the code cannot tell you

* **An outcome is a pure function of the unit.** Whatever depends on the computer, such as time, memory that is missing or the depth
  of the native stack, is a `HostError`: never signed, never a vote, never held against anybody.
* **What a kernel can observe is frozen by `RUNTIME_ID`.** Any change to it, to an engine setting or to the version of wasmtime
  needs a new id once a version has been released. None has been so far.
* **Say what is true.** "Proven" means that this computer repeated the work. Signatures are never called proof, however many.
* **Nobody is punished for a kernel, a network or a slow computer.** Only different answers to the same task count, and only after
  the referee has repeated it.
* **Whatever volunteers can choose, a cheat will choose.** Every way to return a task, every reason, every limit that can be seen from
  outside has been used by some reviewer to steer who gets which task. Extend the simulation when you add one.
* **A fix comes with a test that fails without it.** Undo the fix and look. Several tests here passed for the wrong reason at first.
* **The pages are tested.** Limits, paths, messages, commands, versions and odds in `docs/` and the README are compared with the code
  by `tests/test_documentation.py`.
* **The base package stays small.** All of its dependencies run on the computers of strangers.

## Traps that cost time before

* `PYTHONUNBUFFERED=1`, which many containers for agents set, hides errors that everybody else sees at exit.
* Windows does not replace a file while anybody reads it: use `csci.paths.patiently`. Its clock can stand still for 16 ms, so never
  expect `time.monotonic()` to have moved. Its numbers for errors differ from those of Linux.
* On macOS and Windows, `J.txt` and `j.txt` are one file.
* Compiled kernels look different on ARM. Search for data in them, not for machine code.
* Every system has a lockdown of its own: Landlock, seccomp and a limit for data on Linux, Seatbelt and a limit for address space on
  macOS, none on Windows. What works on one of them says nothing about the others.
* When threads are involved, make the order certain, and wait for the thing itself (`eventually` in `tests/net/support.py`). Sleeping
  fails on a busy computer sooner or later.
