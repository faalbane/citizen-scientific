"""The surface of the command line: names, options and help texts."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from csci import __version__
from csci.cli import authoring, computations, evidence, operator, volunteer
from csci.cli.console import Console
from csci.cli.errors import needs_extra
from csci.cli.session import HUB_VARIABLE, add_allow_http, add_hub_options
from csci.cli.values import (
    parse_count,
    parse_duration,
    parse_id,
    parse_key,
    parse_line,
    parse_listener,
    parse_port,
    parse_replay,
    parse_size,
    parse_volunteer_name,
)

Command = Callable[[argparse.Namespace, Console], int]
Commands = Any  # what add_subparsers returns has no public name

DEFAULT_PORT: Final = 8765

ABOUT: Final = """\
Citizen Scientific: volunteer computing whose results anyone can check.

New here? csci demo shows on this computer how it works, in about a minute.
"""

NOTES: Final = """\
environment variables:
  CSCI_HUB        the hub to use when none is given
  CSCI_HOME       where your key and the keys of the hubs you know are kept
  CSCI_CACHE_DIR  where downloads are kept; may be deleted at any time

exit status:
  0    all is well
  1    the answer is bad: a task failed, a result is wrong, a computer is unfit
  2    csci could not do what you asked for, which says nothing about any result
  130  interrupted
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="csci", description=ABOUT, epilog=NOTES, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--version", action="version", version=f"csci {__version__}")
    parser.set_defaults(command=None, group=parser)
    commands = parser.add_subparsers(title="commands", metavar="COMMAND")
    _demo(commands)
    _volunteer(commands)
    _authoring(commands)
    _computations(commands)
    _evidence(commands)
    _operator(commands)
    return parser


def _add(commands: Commands, name: str, command: Command, summary: str, about: str = "") -> argparse.ArgumentParser:
    """A command with a line for the overview and a longer text for its own help."""
    description = f"{summary[0].upper()}{summary[1:]}.\n\n{about}"
    parser: argparse.ArgumentParser = commands.add_parser(
        name, help=summary, description=description, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.set_defaults(command=command)
    return parser


def _group(commands: Commands, name: str, summary: str, about: str) -> Commands:
    """A command that only has subcommands. Used alone, it shows its help."""
    parser = commands.add_parser(
        name, help=summary, description=about, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.set_defaults(command=None, group=parser)
    return parser.add_subparsers(title="commands", metavar="COMMAND")


# --- demo -----------------------------------------------------------------------------------------------


def run_demo(args: argparse.Namespace, console: Console) -> int:
    with needs_extra("hub"):
        from csci import demo  # noqa: PLC0415 - volunteers do not have the packages that a hub needs
    return demo.run(console, port=args.port, keep=args.keep)


def _demo(commands: Commands) -> None:
    parser = _add(
        commands,
        "demo",
        run_demo,
        "watch a hub, three honest volunteers and a cheat at work",
        """\
Everything happens on this computer and takes about a minute. The volunteers count
the primes below ten million and fold a small protein. You see how the cheat is caught,
how the results compare with the published ones, and what happens to somebody who edits
the evidence. It needs no network and leaves nothing behind.
""",
    )
    parser.add_argument(
        "--port", type=parse_port, default=0, metavar="N", help="port of the hub (default: any free one)"
    )
    parser.add_argument("--keep", action="store_true", help="leave the hub running for a look at the dashboard")


# --- volunteers -----------------------------------------------------------------------------------------


def _volunteer(commands: Commands) -> None:
    parser = _add(
        commands,
        "work",
        volunteer.work,
        "donate computing time to a hub",
        """\
Fetches tasks, runs them in a sandbox at the lowest priority, signs the results and hands
them in, until you stop it. Ctrl-C finishes the current tasks; a second Ctrl-C stops at
once and gives them back.

Tasks are programs by people you do not know. They get no access to files, the network
or anything else on this computer.
""",
    )
    parser.add_argument("hub", nargs="?", metavar="HUB", help=f"address of the hub (default: ${HUB_VARIABLE})")
    parser.add_argument(
        "--name",
        type=parse_volunteer_name,
        help="public name on the hub's pages (default: a random one); remembered for next time",
    )
    parser.add_argument(
        "--cores", type=parse_count, metavar="N", help="tasks to run at the same time (default: half of the cores)"
    )
    parser.add_argument(
        "--memory",
        type=parse_size,
        metavar="SIZE",
        help="memory for all tasks together, such as 4GiB (default: a quarter, but at least 1GiB)",
    )
    parser.add_argument(
        "--disk",
        type=parse_size,
        default=volunteer.DEFAULT_DISK,
        metavar="SIZE",
        help="disk space for the files of all running tasks and those kept for later ones (default: 2GiB)",
    )
    parser.add_argument(
        "--max-task-time",
        type=parse_duration,
        default=volunteer.DEFAULT_TASK_SECONDS,
        metavar="DURATION",
        help="give a task back if it takes longer than, for example, 90m (default: 6h)",
    )
    parser.add_argument("--tasks", type=parse_count, metavar="N", help="stop after this many tasks")
    parser.add_argument("--until-idle", action="store_true", help="stop when the hub has nothing left to do")
    add_allow_http(parser)
    parser.add_argument(
        "--wasm-only",
        action="store_true",
        help="work even if the operating system offers no second barrier around the sandbox (macOS, Windows, old Linux)",
    )

    _add(
        commands,
        "doctor",
        volunteer.doctor,
        "check whether this computer can contribute",
        """\
Runs a reference program in the sandbox, compares the result with the one that every
other computer gets, and shows how well tasks are isolated here. The output contains
nothing private, so it can go into a bug report.
""",
    )
    _add(
        commands,
        "id",
        volunteer.show_id,
        "show your public id and where your key is",
        """\
Your key is your account with every hub, as a volunteer and as a scientist. It is created
when it is first needed. Only the public id goes to standard output, so that
csci hub authorize DIR "$(csci id)" works.
""",
    )


# --- scientists -----------------------------------------------------------------------------------------


def _authoring(commands: Commands) -> None:
    parser = _add(
        commands,
        "run",
        authoring.run,
        "run a graph on this computer, without a hub",
        """\
Uses the same sandbox and the same rules as volunteers do, so every result has the digest
that volunteers will get. Shows what each task used, the final outputs, and hints about
what to fix before you submit the graph.

  csci run graph.py -p limit=1e7 -o results
""",
    )
    authoring.add_graph_options(parser)
    parser.add_argument(
        "--jobs",
        type=parse_count,
        metavar="N",
        help="tasks to run at the same time (default: one per core, if memory allows)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="DIR",
        help="write the final outputs to DIR/TASK/NAME instead of printing them",
    )
    parser.add_argument(
        "--json", action="store_true", help="print a JSON document; everything else goes to standard error"
    )

    kernels = _group(
        commands, "kernel", "build kernels, the programs that tasks run", "Build kernels, the programs that tasks run."
    )
    parser = _add(
        kernels,
        "build",
        authoring.build_kernel,
        "compile C sources into a kernel",
        """\
The same sources give the same file on every computer, so others can check that your
published kernel is your published source. Everything after -- goes to the compiler.

WebAssembly is a 32-bit platform: long, size_t and pointers have 32 bits. Count with
long long, int64_t or uint64_t. The stack has 1 MiB. docs/kernels.md says more.

  csci kernel build sieve.c -o sieve.wasm -- -O3 -DLIMIT=100
""",
    )
    parser.add_argument(
        "sources", nargs="+", type=Path, metavar="SRC", help="C source files, in or below one directory"
    )
    parser.add_argument(
        "-o", "--output", type=Path, required=True, metavar="OUT", help="the kernel to write, such as sieve.wasm"
    )


def _computations(commands: Commands) -> None:
    parser = _add(
        commands,
        "submit",
        computations.submit,
        "hand a graph to a hub's volunteers",
        """\
Uploads the kernels and inputs that the hub does not have yet, and starts the computation.
All of it becomes public and stays public, together with the results. The hub's operator
has to authorize your key once; if that is missing, csci shows the command.
""",
    )
    authoring.add_graph_options(parser)
    add_hub_options(parser)
    parser.add_argument("--yes", action="store_true", help="do not ask before submitting")
    parser.add_argument(
        "--wait", action="store_true", help="wait for the end; the exit status tells whether it succeeded"
    )

    parser = _add(
        commands,
        "status",
        computations.status,
        "show how a hub or one of its runs is doing",
        """\
Of the accepted results, some were audited (the hub re-executed them and got the same),
certified (a checker program accepted them) or voted (enough volunteers returned the
same). Pending ones will still be audited; doubted ones rest on somebody who was caught.
""",
    )
    parser.add_argument("run", nargs="?", type=parse_id, metavar="RUN", help="id of a run (default: an overview)")
    add_hub_options(parser)
    parser.add_argument("--json", action="store_true", help="print a JSON document")

    parser = _add(
        commands,
        "logs",
        computations.logs,
        "show what a finished task printed",
        """\
Prints the standard output and the standard error of one task, also if it failed. They
become public when the hub has settled the task, not before.
""",
    )
    parser.add_argument("run", type=parse_id, metavar="RUN", help="id of the run")
    parser.add_argument("task", type=parse_id, metavar="TASK", help="id of the task")
    add_hub_options(parser)

    parser = _add(
        commands,
        "results",
        computations.results,
        "download the final results of a run",
        """\
Writes DIR/TASK/NAME for every output of the tasks that nothing depends on, and
DIR/CONTRIBUTORS.md, a list of the volunteers for your acknowledgements.
""",
    )
    parser.add_argument("run", type=parse_id, metavar="RUN", help="id of the run")
    parser.add_argument("-o", "--output", type=Path, required=True, metavar="DIR", help="directory to write to")
    add_hub_options(parser)

    parser = _add(
        commands,
        "cancel",
        computations.cancel,
        "stop a run that you submitted",
        """\
Volunteers stop working on it. Results that were accepted already stay public, and the hub
uses them again if you submit the same tasks later.
""",
    )
    parser.add_argument("run", type=parse_id, metavar="RUN", help="id of the run")
    add_hub_options(parser)


# --- everybody ------------------------------------------------------------------------------------------


def _evidence(commands: Commands) -> None:
    parser = _add(
        commands,
        "export",
        evidence.export,
        "save a finished run with all its evidence to one file",
        """\
The file holds the programs, the inputs, the signed results and the relevant part of the
hub's public log. Anybody can check it with csci verify, for example next to a paper.
""",
    )
    parser.add_argument("run", type=parse_id, metavar="RUN", help="id of the run")
    parser.add_argument("-o", "--output", type=Path, metavar="FILE", help="file to write (default: RUN.zip)")
    add_hub_options(parser)

    parser = _add(
        commands,
        "verify",
        evidence.verify,
        "check an exported run, without trusting the hub or the volunteers",
        """\
Walks through the whole computation, checks every signature against the hub's public log,
runs every checker program again and re-executes tasks. The last lines say what that
established. Only what was run again here does not depend on anybody else.

The exit status is 0 if everything fits together, 1 if something is wrong, and 2 if the
file leaves something open.
""",
    )
    parser.add_argument("bundle", type=Path, metavar="BUNDLE", help="a file written by csci export")
    parser.add_argument(
        "--hub-key",
        type=parse_key,
        metavar="KEY",
        help="the hub's key as published by the project (default: the one in the bundle, if you know that hub)",
    )
    parser.add_argument(
        "--replay",
        type=parse_replay,
        metavar="all|N",
        help="re-execute all tasks, or N of them (default: those that only the hub vouches for or that a volunteer disputed, "
        "and as many others as take about a minute)",
    )
    parser.add_argument("--online", metavar="URL", help="also ask the hub whether it has retracted anything since")
    parser.add_argument(
        "--extract", type=Path, metavar="DIR", help="write the final outputs to DIR, unless something is wrong"
    )
    parser.add_argument(
        "--json", action="store_true", help="print a JSON document; everything else goes to standard error"
    )


# --- operators ------------------------------------------------------------------------------------------


def _operator(commands: Commands) -> None:
    hub = _group(
        commands,
        "hub",
        "run a hub of your own",
        "Run a hub of your own. All commands work on the hub's directory, also while it is being served.",
    )

    def command(name: str, function: Command, summary: str, about: str = "") -> argparse.ArgumentParser:
        parser = _add(hub, name, function, summary, about)
        parser.add_argument("directory", type=Path, metavar="DIR", help="the hub's directory")
        return parser

    parser = command(
        "init",
        operator.init,
        "create a hub",
        "Creates DIR with a new key and default settings, and allows your own key to submit.\n",
    )
    parser.add_argument(
        "--name", type=parse_line, default="A csci hub", help="what volunteers see; can be changed later in hub.toml"
    )
    parser.add_argument(
        "--trusted-proxy",
        action="append",
        default=[],
        metavar="NETWORK",
        help="address or network of the web server in front of the hub, such as 127.0.0.1, without which all volunteers "
        "seem to share one address; may be repeated, and changed later in hub.toml",
    )
    parser.add_argument(
        "--proxy-sends-files",
        action="store_true",
        help="that web server sends public files itself, as with deploy/Caddyfile; can be changed later in hub.toml",
    )

    parser = command(
        "serve",
        operator.serve,
        "start a hub",
        """\
Runs until it is stopped with Ctrl-C or SIGTERM. Volunteers survive that: they keep
computing and deliver their results when the hub is back.
""",
    )
    parser.add_argument("--host", default="127.0.0.1", metavar="H", help="address to listen on (default: 127.0.0.1)")
    parser.add_argument(
        "--port", type=parse_port, default=DEFAULT_PORT, help=f"port to listen on (default: {DEFAULT_PORT})"
    )
    parser.add_argument(
        "--metrics",
        type=parse_listener,
        metavar="H:PORT",
        help="also offer numbers for Prometheus at http://H:PORT/metrics, such as 127.0.0.1:9464; not for the public",
    )
    parser.add_argument(
        "--log-format",
        choices=("text", "json"),
        default="text",
        help="how to write messages to standard error: for people, or one JSON object for each (default: text)",
    )

    command(
        "upgrade",
        operator.upgrade,
        "bring a hub's database up to date after csci was upgraded",
        """\
csci hub serve does this by itself when it starts. This command does it without starting
the hub, for example to see how long it takes. The database is checked and copied first.
Stop the hub before; an older csci cannot open it afterwards, only the copy.
""",
    )

    command(
        "status",
        operator.status,
        "show what is going on, and whether the hub needs you",
        """\
Says whether the server is running, who may submit and how much the hub still has to
check. Warns if the disk is nearly full or if a decision is waiting for you.
""",
    )

    parser = command(
        "authorize",
        operator.authorize,
        "allow a key to submit computations",
        """\
Whatever its owner submits will run on your volunteers' computers and be published by your
hub, so authorize people you trust.
""",
    )
    parser.add_argument("key", type=parse_key, metavar="KEY", help="what csci id prints on the scientist's computer")
    parser.add_argument("--note", type=parse_line, metavar="TEXT", help="whose key it is, for yourself")

    parser = command(
        "revoke",
        operator.revoke,
        "no longer allow a key to submit",
        "Computations that its owner submitted earlier go on.\n",
    )
    parser.add_argument("key", type=parse_key, metavar="KEY", help="as csci hub status lists it")

    parser = command(
        "cancel",
        operator.cancel,
        "stop anybody's run",
        "Whoever submitted a run can also stop it, with csci cancel RUN.\n",
    )
    parser.add_argument("run", type=parse_id, metavar="RUN", help="id of the run")

    command(
        "volunteers",
        operator.volunteers,
        "list the volunteers",
        """\
Shows what they contributed, when they were last seen, and why somebody is suspended. The
first column is the beginning of their id, which approve, suspend and reinstate accept.
""",
    )

    parser = command(
        "approve",
        operator.approve,
        "vouch for a volunteer",
        """\
For people you know. Their results count in full from the start, without being checked by
the hub first, even if several of them share a network. Random audits go on.
""",
    )
    _add_volunteer_id(parser)

    parser = command(
        "suspend",
        operator.suspend,
        "exclude a volunteer",
        "Results of this volunteer that are still undecided become void. Accepted ones stay.\n",
    )
    _add_volunteer_id(parser)
    parser.add_argument("--reason", type=parse_line, required=True, metavar="TEXT", help="shown to the volunteer")

    parser = command(
        "reinstate",
        operator.reinstate,
        "give a suspended volunteer a fresh start",
        """\
For somebody who was suspended by mistake or has repaired the computer. Trust has to be
earned again.
""",
    )
    _add_volunteer_id(parser)

    command(
        "trust-referee",
        operator.trust_referee,
        "let a hub go on that has overruled suspiciously many volunteers",
        "Explains what happened and asks before it changes anything.\n",
    )

    parser = command(
        "backup",
        operator.backup,
        "write everything the hub knows to one tar file",
        """\
Works while the hub is running. Copying the directory by hand does not: the newest entries
of the database would be missing. The backup is read again and checked before it counts.
It contains the hub's private key.

  csci hub backup /srv/csci /backups --keep 7 --every 24h
""",
    )
    parser.add_argument(
        "target", type=Path, metavar="FILE|DIR", help="the tar file to create, or a directory to put it into"
    )
    parser.add_argument(
        "--keep", type=parse_count, metavar="N", help="delete this hub's older backups in that directory, except for N"
    )
    parser.add_argument(
        "--every", type=parse_duration, metavar="DURATION", help="go on and make one after every, for example, 24h"
    )

    parser = _add(
        hub,
        "restore",
        operator.restore,
        "make a hub out of a backup",
        """\
Checks the backup and every file in it. A backup that is older than what volunteers have
seen is worth nothing, because they refuse a hub whose log got shorter. So give the newest
checkpoint you can find: the file of that name in the directory of the hub that was lost.
""",
    )
    parser.add_argument("backup", type=Path, metavar="BACKUP", help="what csci hub backup has written")
    parser.add_argument("directory", type=Path, metavar="DIR", help="the directory to create")
    parser.add_argument("--checkpoint", type=Path, metavar="FILE", help="refuse the backup if it is older than this")


def _add_volunteer_id(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("volunteer", metavar="ID", help="the volunteer's id, or enough of its first digits")
