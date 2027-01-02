# Citizen Scientific

**Folding@home for verifiable computational science.**

Scientists describe a computation as a graph of small programs. Volunteers run them on their own computers, in a sandbox.
Every result comes with evidence that anybody can check, without trusting the volunteers or the project that organised
them.

The command is `csci`. This is version 0.1: it works end to end and is tested hard, but it is young. The protocol will
change before 1.0.

## See it work

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/faalbane/citizen-scientific
cd citizen-scientific
uv run csci demo
```

In about a minute, on your computer alone, this starts a hub and four volunteers, one of whom cheats. They count the primes
below ten million and fold a small protein. You see the cheat being caught, the results next to the known answers, and what
happens to somebody who edits the evidence afterwards.

If you only want to look: [a recording of that hub's dashboard](https://faalbane.github.io/citizen-scientific/).

## Volunteer

```bash
uv run csci work https://hub.example.org
```

That is all. Your computer gets tasks, runs them at the lowest priority, and signs the results. `--cores`, `--memory` and
`--max-task-time` set the limits. Ctrl-C finishes the current tasks and stops.

Tasks are WebAssembly programs from people you do not know, so they get nothing: no files, no network, no clock, no way to
start other programs. [What volunteering means for your computer](docs/volunteering.md).

## Describe a computation

```python
from pathlib import Path
from csci import Graph, quorum

graph = Graph("twin-primes", title="Twin primes below ten million")
sieve = graph.kernel("sieve", Path("sieve.wasm"))
merge = graph.kernel("merge", Path("merge.wasm"))

step = 1_000_000
files = {}
for n in range(10):
    part = graph.task(f"part-{n}", sieve, args=[n * step, (n + 1) * step], verify=quorum(2))
    files[f"in/{part.id}"] = part.stdout
graph.task("total", merge, args=[f"/{path}" for path in files], files=files, verify=quorum(3))
```

Kernels are ordinary programs that read files and write files. Write them in C (`csci kernel build` compiles them), in Rust,
Go or anything else that targets `wasm32-wasip1`, or as [plain Python scripts](examples/pi-digits).

```bash
csci run graph.py                                        # on your own machine, no hub needed
csci submit graph.py --hub https://hub.example.org       # hand it to volunteers
csci results twin-primes-1 --hub https://hub.example.org -o results/
```

## Check a computation

```bash
csci export twin-primes-1 --hub https://hub.example.org -o twin-primes.zip
csci verify twin-primes.zip --replay all
```

The file holds the programs, the inputs, the signed results and the relevant part of the hub's public log. `csci verify`
walks through the whole graph, and says exactly what it established:

```
PROVEN HERE. This computer re-executed 11 of 11 tasks and got exactly the recorded results.
This does not depend on the hub or the volunteers being honest. It does depend on this computer, on the csci
runtime, and on the kernels computing what the title claims, which csci cannot judge.
```

Put such a file next to a paper, and a reader can check the computation behind it.

## How it works

```mermaid
flowchart LR
    S[Scientist] -- graph of tasks --> H[Hub]
    H -- task --> A[Volunteer A]
    H -- same task --> B[Volunteer B]
    A -- signed result --> H
    B -- signed result --> H
    H -- "agree: accept, audit at random<br/>differ: run it itself" --> L[(Public log)]
    L -- bundle --> R[Anybody]
    R -- re-run any task --> R
```

The idea underneath is that **running a task is a pure function**. The same kernel and inputs give the same output on every
computer, down to the last bit and the number of instructions executed: Linux, macOS or Windows, Intel or ARM. csci has its
own small runtime for that, with a virtual clock, seeded randomness, an in-memory file system and canonical floating-point
results.

So there is no fuzzy comparison of results. Two volunteers either agree completely or one of them is wrong, and then the hub
runs the task itself. Agreement between newcomers is checked too, and accepted results are audited at random. If a result
turns out to be wrong later, it is publicly retracted and everything that depended on it is computed again.

Some results are hard to find but easy to check. For those, one volunteer and a small checker program are enough.

[The trust model](docs/trust-model.md) explains who could cheat, what happens then, and how likely it is that somebody gets
away with it.

## Examples

| | What | How it is verified |
|---|---|---|
| [primes](examples/primes) | primes, twin primes and record gaps below any limit | quorum |
| [folding](examples/folding) | protein folding on a lattice | checker program |
| [ising](examples/ising) | a magnet losing its magnetism, against the exact solution | quorum |
| [pi-digits](examples/pi-digits) | hexadecimal digits far into pi, in plain Python | quorum |

All of them reproduce independently known results, and their tests check that they do.

## What it cannot do yet

* **No GPUs and no native code.** That is the price of bit-for-bit results. Kernels in C take about two to three times as long
  as native ones, and Python scripts about four times as long as usual, without NumPy.
* **On Windows, volunteers are protected by WebAssembly alone.** The second wall, which takes away the sandbox process's rights in
  the operating system, exists only for Linux and macOS. csci was also developed on Linux and is little tried elsewhere.
* **One hub is one server.** In tests it has handled graphs of 40,000 tasks and about a hundred results per second, not a crowd of
  real volunteers. [What stops it from growing](docs/status.md#how-far-one-hub-reaches).
* **Everything is public**: programs, inputs and results.

## Documentation

* [Volunteering](docs/volunteering.md)
* [Writing kernels and graphs](docs/kernels.md)
* [Running a hub](docs/operating-a-hub.md)
* [Trust model](docs/trust-model.md)
* [The deterministic runtime](docs/runtime.md)
* [Protocol](docs/protocol.md)
* [Where the project stands](docs/status.md), and [why things are the way they are](docs/decisions.md)

## Related work

[BOINC](https://boinc.berkeley.edu) and [Folding@home](https://foldingathome.org) have run volunteer computing at an
enormous scale for more than twenty years, with native and GPU programs. csci gives up that speed to get results that
strangers can check. The public log borrows its design from
[Certificate Transparency](https://certificate.transparency.dev), and the sandbox stands on
[wasmtime](https://wasmtime.dev).

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems privately, as
described in [SECURITY.md](SECURITY.md).

MIT licensed. The compiled kernels contain parts of other open-source projects: see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Agent Onboarding & Contributor Reference

> **Agent Quick Start:** Read this `README.md` before editing code. Also review `AGENTS.md` and `CLAUDE.md` for existing project-specific agent instructions.

### Overview & Live Status
- **Repository:** `faalbane/citizen-scientific` (Public, default branch `main`)
- **Primary Stack:** Python
- **Live URLs / Domains:** Use only endpoints explicitly documented in this repository or its workflows (none fabricated).

### Repository Map
| Path | Role |
|---|---|
| `.dockerignore` | Repository directory or file |
| `AGENTS.md` | Universal agent execution instructions |
| `CHANGELOG.md` | Documentation file |
| `CITATION.cff` | Repository directory or file |
| `CLAUDE.md` | Claude Code repository instructions |
| `CODE_OF_CONDUCT.md` | Documentation file |
| `CONTRIBUTING.md` | Documentation file |
| `Dockerfile` | Container build specification |
| `LICENSE` | Repository directory or file |
| `README.md` | Primary repository overview and agent onboarding |
| `SECURITY.md` | Documentation file |
| `THIRD_PARTY_NOTICES.md` | Documentation file |
| `deploy` | Repository directory or file |
| `docs` | Project documentation and design notes |
| `examples` | Repository directory or file |
| `pyproject.toml` | Python project manifest and dependencies |
| `src` | Primary application source code |
| `tests` | Automated test suite |
| `tools` | Developer and lab tooling |
| `uv.lock` | Repository directory or file |

### Local Setup & Verification
```bash
uv sync
uv run pytest
```

### Environment & Secrets (Names Only)
Never commit, print, echo, or paste real secret values.

**GitHub Actions Secret Names:**
- None currently configured in GitHub Actions secrets (`gh secret list` returned none).

**Detected Environment Variable Names:**
- None detected in top-level manifests or `.env.example`.

### CI/CD, Deployment & Rollback
- `ci.yml` (CI): triggers on push, pull_request.
- `release.yml` (Release): triggers on push.
- **Rollback:** Never force-push `main`. Roll back by reverting the offending commit on `main` (`git revert --no-edit <sha> && git push origin main`).

### Persistent State Guardrails & Contributor Rules
- Never commit `.env` files, API keys, credentials, or production user data.
- Keep persistent state outside deploy/build output directories when deploying to hosts or VMs.
- Run local verification checks before pushing, and update this `README.md` whenever architecture, commands, workflows, or env/secret names change.
- Keep documentation and user-facing text free of em dashes and en dashes.
