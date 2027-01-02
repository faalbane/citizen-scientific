# Contributing

Bug reports, questions, examples and documentation are as welcome as code. For anything larger than a fix, please open an
issue first, so that nobody works in vain.

## Setting up

```bash
uv sync
uv run pytest
```

That installs everything, including the C compiler for kernels, and runs all tests, which takes about five minutes. Before you
send a change:

```bash
uv run ruff check . && uv run ruff format . && uv run mypy
```

`CSCI_SIM_SEEDS=2000 uv run pytest tests/hub/test_simulation.py` runs a longer campaign of random hubs full of cheats. Do
that after touching `src/csci/hub`.

## Finding your way

| | |
|---|---|
| `runtime/` | runs one unit, deterministically and locked down |
| `model.py`, `evidence.py`, `canonical.py` | what is hashed and signed |
| `dag.py`, `sdk.py`, `local.py` | graphs, how to write them, running them without a hub |
| `hub/decisions.py` | when a result is believed; start here to understand the hub |
| `hub/graphs.py`, `hub/core.py` | progress through a graph; volunteers and their leases |
| `hub/referee.py`, `hub/log.py` | the hub checking for itself; the public log |
| `worker/` | the volunteer's harness |
| `verify.py`, `bundle.py` | checking a finished computation |
| `client.py`, `transport.py`, `hub/app.py` | both ends of the network, and how neither trusts it |
| `cli/`, `demo.py` | the command line |
| `hub/static/` | the dashboard: plain JavaScript, no build step |

[Why things are the way they are](docs/decisions.md) gives the reasons, and [where the project stands](docs/status.md) says what is
checked, what is not, and what comes next. Coding agents find what they need to know first in [AGENTS.md](AGENTS.md).

## What we care about

* **Say what is true.** An interface that overstates what was verified is a bug, even if every line works.
* **Say why.** Comments explain reasons, not mechanics.
* **Prove it.** A fix comes with a test that fails without it. For rules of the hub, extend the simulation's invariants.
* **Keep the volunteer's side small.** Every dependency of the base package runs on strangers' computers.

## Changing the runtime

Every unit names the runtime it was made for, and its results are compared bit for bit. So any change to what a kernel can
observe, to an engine setting, or to the version of wasmtime needs a new `RUNTIME_ID` in `runtime/abi.py`, even if no test
moves. Hubs and volunteers then have to upgrade together, so such changes are collected for a release.

Digests in tests marked *golden* may only change together with the runtime id, or with the kernel they belong to. If one
differs on your computer and you changed nothing, you have found something important: please report it.

## Changing the database

Hubs live for years, so every released version of the schema can be brought up to the newest one.

1. Before you change anything, run `uv run python -m tests.hub.old_hubs`. It writes a hub and a schema of the version at hand.
   Commit both files: from then on, the tests prove that such a hub can go on.
2. Change the schema in `hub/db.py` and give `SCHEMA_VERSION` the next number.
3. Add the step to `hub/migrations.py`. It says what goes into every new column and table for the rows that are there already.
   `tests/hub/test_migrations.py` compares the result with a new hub and names whatever is missing.

As long as no version with the newest number has been released, step 3 is all there is to do.

## The page with the recorded dashboard

https://faalbane.github.io/citizen-scientific/ is the branch `gh-pages`. If the dashboard has changed, record it again as described
in `tools/record_dashboard.py`, and replace the content of that branch.

## Releasing

1. Update `version` in `pyproject.toml`, `__version__` in `src/csci/__init__.py`, `CHANGELOG.md` and `CITATION.cff`, and run
   `uv lock`, because `uv.lock` names the version as well.
2. Push a tag such as `v0.1.1`. The release workflow tests, builds and publishes it.

Before the very first release, use full addresses for the links in `README.md`, since relative ones lead nowhere on PyPI.
