"""Commands for the people who run a hub: ``csci hub ...``.

All of them work on the hub's directory, also while it is being served: every change is one database transaction.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import logging
import shutil
import socket
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from ipaddress import ip_address
from pathlib import Path
from typing import Final, NoReturn

from csci.cli.console import Console, JsonFormatter, logging_to_stderr
from csci.cli.errors import BAD, EXPLAINED, FINE, TROUBLE, CliError, explain, needs_extra
from csci.cli.locks import held
from csci.cli.session import own_identity
from csci.cli.values import format_duration, format_size, format_time, plural
from csci.hub import backups, migrations, queries
from csci.hub.backups import KEY, SETTINGS
from csci.hub.config import HubConfig
from csci.hub.core import Hub
from csci.identity import short_id
from csci.model import Limits
from csci.runtime.sandbox import memory_needed
from csci.worker.platform import total_memory

log = logging.getLogger("csci.hub")

LOCK_FILE: Final = "serve.lock"
BACKUP_RETRY_SECONDS: Final = 600.0

TRUST_REFEREE: Final = (
    "This hub re-executed tasks and overruled so many volunteers within a day that it stopped judging and waits for you.",
    "One explanation is a person with many accounts. The other is that some kind of computer calculates differently because of "
    "a bug, and then the volunteers are honest and the one that is wrong may be this machine. Look at csci hub volunteers: if "
    "the suspended ones share a platform, do not go on, and report it.",
    "If you go on, this machine executes the disputed tasks again, its results count, and volunteers who returned the same "
    "wrong result as somebody else are suspended.",
)


# --- opening a hub --------------------------------------------------------------------------------------


def check_is_whole(directory: Path) -> None:
    """Make sure that this is a hub and that nothing essential is missing.

    Opening a hub creates what is not there. That is right for a new one. An old one would start again with an empty log
    under its old key, which is what its volunteers take for tampering.
    """
    HubConfig.load(directory / SETTINGS)
    for name in (KEY, backups.DATABASE):
        if not (directory / name).is_file():
            raise CliError(
                f"{directory / name} is missing. Restore the hub from a backup: its volunteers remember its key and its log, "
                "and refuse any other."
            )


@contextmanager
def opened(directory: Path) -> Iterator[Hub]:
    """The hub in ``directory``."""
    check_is_whole(directory)
    try:
        hub = Hub(directory)
    except (RuntimeError, ValueError) as exc:  # a database of another version, a damaged key
        raise CliError(f"cannot open the hub in {directory}: {exc}") from exc
    with contextlib.closing(hub):
        yield hub


@contextmanager
def serving_alone(directory: Path) -> Iterator[None]:
    """Hold the hub's lock file, or refuse if another process does.

    Two servers on one directory would each hand out leases and run their own referee. The operating system releases the lock
    when the process ends, however it ends, so there is never a stale one to delete.
    """
    with ExitStack() as stack:
        try:
            stack.enter_context(held(directory / LOCK_FILE))
        except OSError as exc:
            raise CliError(f"the hub in {directory} is already being served by another process.") from exc
        yield


def _is_served(directory: Path) -> bool:
    try:
        with serving_alone(directory):
            return False
    except CliError:
        return True


# --- a newer csci ---------------------------------------------------------------------------------------


def upgrade(args: argparse.Namespace, console: Console) -> int:
    directory: Path = args.directory
    check_is_whole(directory)
    with serving_alone(directory):
        copy = _bring_up_to_date(directory, console.note)
    if copy is None:
        console.say(f"The database of the hub in {directory} is up to date.")
    return FINE


def _bring_up_to_date(directory: Path, say: Callable[[str], None]) -> Path | None:
    """Do what a newer csci needs. Call this while nobody else can serve the hub."""
    copy = migrations.upgrade(directory, say)
    if copy is not None:
        say(f"The database is up to date. Delete {copy} once you are sure that you will not go back to the older csci.")
    return copy


# --- init and serve -------------------------------------------------------------------------------------


def init(args: argparse.Namespace, console: Console) -> int:
    directory: Path = args.directory
    me = own_identity(console)
    memory = _referee_memory(total_memory())
    identity = Hub.create(directory, args.name, args.trusted_proxy, memory, proxy_sends_files=args.proxy_sends_files)
    with contextlib.closing(Hub(directory)) as hub:
        hub.authorize(me.id, "created this hub")
    console.say(f"Created the hub {args.name} in {directory}")
    console.say(f"Its key is {identity.id}")
    console.say("Your own key may submit computations to it.")
    console.say()
    console.say("Next")
    console.table(
        [
            ("start it", f"csci hub serve {directory}"),
            ("let this computer work for it", "csci work http://127.0.0.1:8765"),
            ("hand in a computation", "csci submit GRAPH.py --hub http://127.0.0.1:8765"),
        ],
        indent="  ",
    )
    console.say()
    console.warn(
        f"copy {directory / KEY} to a safe place now. It is the hub's identity. If you lose it, volunteers will not accept a "
        "replacement and you have to start a new hub; whoever else has it can pose as yours."
    )
    return FINE


def _referee_memory(available: int) -> int:
    """The largest tasks that a computer with this much memory can execute again, and still do something else."""
    sizes = [2048, 1024, 512, 256, 128, 64]
    fitting = [size for size in sizes if memory_needed(Limits(memory_bytes=size * 2**20)) <= available * 3 / 4]
    return (fitting or sizes[-1:])[0] * 2**20


def serve(args: argparse.Namespace, console: Console) -> int:
    with needs_extra("hub"):
        from csci.hub.server import serve as serve_hub  # noqa: PLC0415 - volunteers do not have these packages
    for_programs = args.log_format == "json"
    layout = JsonFormatter() if for_programs else "%(asctime)s %(levelname)s %(name)s: %(message)s"
    with logging_to_stderr(logging.INFO, layout, also=("uvicorn", "asyncio")):
        try:
            _serve(args, console, serve_hub, for_programs=for_programs)
        except EXPLAINED as exc:
            if not for_programs:
                raise
            log.critical("%s", explain(exc))  # whoever reads the messages of a hub wants to know why there are no more
            return TROUBLE
    return FINE


def _serve(args: argparse.Namespace, console: Console, serve_hub: Callable[..., None], *, for_programs: bool) -> None:
    directory: Path = args.directory
    warn = log.warning if for_programs else console.warn
    check_is_whole(directory)
    with serving_alone(directory):
        _bring_up_to_date(directory, log.info if for_programs else console.note)
        with opened(directory) as hub:  # find out what is wrong with it before announcing anything
            config, identity = hub.config, hub.id
        check_can_listen(args.host, args.port)
        if args.metrics is not None:
            check_can_listen(args.metrics[0], args.metrics[1], "--metrics")
        address = f"http://{_public_host(args.host)}:{args.port}"
        # Whoever finds something else here than in their hub.toml has lost a part of that file.
        who = "anybody may contribute" if config.registration == "open" else "only volunteers whom you approve"
        proxies = ", ".join(config.trusted_proxies) or "none"
        if for_programs:
            about = {"address": address, "hub": identity, "open_to": who, "proxies": proxies}
            log.info("%s is open", config.name, extra=about)
        else:
            console.say(f"{config.name} is open", "bold")
            console.say(f"Volunteers  csci work {address}")
            console.say(f"Dashboard   {address}/")
            console.say(f"Hub key     {identity}")
            console.say(f"Open to     {who}")
            console.say(f"Proxies     {proxies}")
            if args.metrics is not None:
                console.say(f"Metrics     http://{_in_address(args.metrics[0])}:{args.metrics[1]}/metrics")
        if not _is_loopback(args.host) and not config.trusted_proxies:
            warn(
                f"listening on {args.host} without encryption. Somebody on the way could pose as this hub when a volunteer "
                "connects for the first time, and csci refuses such addresses outside of private networks. Put a web server "
                "with TLS in front, and name it under trusted_proxies in hub.toml."
            )
        needed = memory_needed(Limits(memory_bytes=config.referee_memory_bytes)) * config.referee_cores
        if needed > total_memory():
            warn(
                f"checking the largest tasks that this hub accepts takes {format_size(needed)} of memory, and this computer has "
                f"{format_size(total_memory())}. The system would stop the check, and the computation would fail. Lower "
                "referee_memory_bytes or referee_cores in hub.toml."
            )
        if not for_programs:
            console.say("Ctrl-C stops it. Volunteers keep their work and deliver it when the hub is back.")
        with contextlib.suppress(KeyboardInterrupt):  # how a hub is stopped
            serve_hub(directory, args.host, args.port, args.metrics)
    if for_programs:
        log.info("stopped")
    else:
        console.say("Stopped.")


def check_can_listen(host: str, port: int, option: str = "--port") -> None:
    """Try it, because the web server would only log the reason and exit."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        socket.create_server((host, port), family=family).close()
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            raise CliError(f"port {port} is already in use. Choose another one with {option}.") from exc
        reason = str(exc.strerror or exc).split(" (while", 1)[0]  # Python repeats the address here
        raise CliError(f"cannot listen on {host}, port {port}: {reason}.") from exc


def _is_loopback(host: str) -> bool:
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _public_host(host: str) -> str:
    """What to put into an address for others. Listening everywhere does not tell under which name."""
    try:
        address = ip_address(host)
    except ValueError:
        return host
    return "ADDRESS-OF-THIS-COMPUTER" if address.is_unspecified else _in_address(host)


def _in_address(host: str) -> str:
    return f"[{host}]" if ":" in host else host


# --- looking --------------------------------------------------------------------------------------------


def status(args: argparse.Namespace, console: Console) -> int:
    directory: Path = args.directory
    with opened(directory) as hub:
        stats = queries.stats(hub)
        with hub.db.read() as tx:
            suspended = tx.execute("SELECT count(*) FROM workers WHERE status = 'suspended'").fetchone()[0]
            submitters = tx.execute("SELECT id, note FROM submitters ORDER BY created_at").fetchall()
            overruled = _overruled_lately(tx, hub.now())
        config, identity, parked = hub.config, hub.id, _parked_tasks(hub)
    volunteers, tasks, runs = stats["volunteers"], stats["tasks"], stats["runs"]
    free = shutil.disk_usage(directory).free
    console.say(config.name, "bold")
    console.say(f"Hub key      {identity}")
    console.say(f"Server       {'running' if _is_served(directory) else 'not running'}")
    console.say(
        f"Volunteers   {volunteers['active']:,} active, {volunteers['total']:,} in all, {suspended:,} suspended"
    )
    if overruled:
        kinds = ", ".join(f"{count:,} on {kind}" for kind, count in overruled.most_common())
        console.say(f"Overruled    {plural(overruled.total(), 'volunteer')} within a day: {kinds}")
    console.say(f"Runs         {', '.join(f'{count:,} {state}' for state, count in runs.items() if count) or 'none'}")
    console.say(f"Tasks        {', '.join(f'{count:,} {state}' for state, count in tasks.items() if count) or 'none'}")
    console.say(f"Audits       {stats['audits_waiting']:,} waiting")
    console.say(f"Log entries  {stats['log_size']:,}, of which {stats['retracted']:,} are retracted")
    console.say(f"Disk         {format_size(free)} free")
    made = directory / backups.STAMP
    console.say(f"Last backup  {format_time(int(made.stat().st_mtime)) if made.exists() else 'none'}")
    console.say("May submit")
    for row in submitters:
        console.say(f"  {row['id']}  {row['note']}")
    if free < config.min_free_bytes:
        console.warn(
            f"less than {format_size(config.min_free_bytes)} are free, so the hub has stopped handing out work."
        )
    if stats["needs_operator"]:
        console.warn(
            f"the hub overruled too many volunteers in a day, and {plural(parked, 'task')} will wait until you have had a look: "
            f"csci hub trust-referee {directory}"
        )
    return FINE


def _overruled_lately(tx: sqlite3.Connection, now: float) -> Counter[str]:
    """How many volunteers returned a wrong result within a day, for every kind of system.

    If nearly all of them share one, they are hardly liars. The hub itself stops only once it has overruled many volunteers
    with a record, because anybody can make up new ones. On a hub where all are new, this is where the operator can see it.
    """
    query = "SELECT platform, count(*) AS volunteers FROM workers WHERE overruled_at > ? GROUP BY platform"
    return Counter({row["platform"]: row["volunteers"] for row in tx.execute(query, (now - 86400,))})


def volunteers(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub, hub.db.read() as tx:
        rows = tx.execute("SELECT * FROM workers ORDER BY status, seen_at DESC, id").fetchall()
    if not rows:
        console.say("No volunteers yet.")
        return FINE
    table = [("ID", "NAME", "PLATFORM", "ACCEPTED", "WRONG", "LAST SEEN", "STATUS")]
    for row in rows:
        standing = row["status_reason"] if row["status"] == "suspended" else "approved" if row["approved"] else ""
        state = f"{row['status']}{f': {standing}' if standing else ''}"
        counts = (f"{row['accepted']:,}", f"{row['rejected']:,}")
        table.append(
            (short_id(row["id"]), row["name"], row["platform"], *counts, format_time(int(row["seen_at"])), state)
        )
    console.table(table)
    return FINE


# --- deciding -------------------------------------------------------------------------------------------


def authorize(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        hub.authorize(args.key, args.note or "")
        console.say(f"{args.key} may now submit computations to {hub.config.name}.")
    return FINE


def revoke(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        hub.revoke(args.key)
        console.say(f"{args.key} may no longer submit. Its earlier computations go on; it can still cancel them.")
    return FINE


def cancel(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        hub.cancel(args.run)
    console.say(f"Cancelled {args.run}. Results that were already accepted stay public.")
    return FINE


def _find_volunteer(hub: Hub, prefix: str) -> sqlite3.Row:
    """The one volunteer whose id starts with ``prefix``."""
    digits = prefix.removeprefix("ed25519:")
    with hub.db.read() as tx:
        found = tx.execute(
            "SELECT * FROM workers WHERE substr(id, 9, ?) = ? ORDER BY id LIMIT 6", (len(digits), digits)
        ).fetchall()
    if not found or not digits:
        raise CliError(f"no volunteer's id starts with {prefix!r}. csci hub volunteers {hub.root} lists them.")
    if len(found) > 1:
        candidates = "\n".join(f"  {row['id']}  {row['name']}" for row in found[:5])
        raise CliError(f"{prefix!r} fits several volunteers. Give more digits:\n{candidates}")
    row: sqlite3.Row = found[0]
    return row


def _label(volunteer: sqlite3.Row) -> str:
    return f"{volunteer['name']} ({short_id(volunteer['id'])})"


def approve(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        volunteer = _find_volunteer(hub, args.volunteer)
        hub.approve(volunteer["id"])
    console.say(
        f"Approved {_label(volunteer)}. Results count in full from now on, like those of a volunteer with a long record."
    )
    return FINE


def suspend(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        volunteer = _find_volunteer(hub, args.volunteer)
        if volunteer["status"] == "suspended":
            raise CliError(f"{_label(volunteer)} is suspended already: {volunteer['status_reason']}")
        hub.suspend(volunteer["id"], args.reason)
    console.say(f"Suspended {_label(volunteer)}. Undecided results of this volunteer are void; accepted ones stay.")
    return FINE


def reinstate(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        volunteer = _find_volunteer(hub, args.volunteer)
        hub.reinstate(volunteer["id"])
    standing = "still approved" if volunteer["approved"] else "as a newcomer, whose results are checked first"
    console.say(f"Reinstated {_label(volunteer)}, {standing}.")
    return FINE


def _parked_tasks(hub: Hub) -> int:
    """Tasks that wait for the operator."""
    with hub.db.read() as tx:
        query = "SELECT count(*) FROM jobs WHERE state = 'review' AND review = 'operator'"
        return int(tx.execute(query).fetchone()[0])


def trust_referee(args: argparse.Namespace, console: Console) -> int:
    with opened(args.directory) as hub:
        if not hub.needs_operator():
            console.say("The hub is not waiting for this decision.")
            return FINE
        for paragraph in TRUST_REFEREE:
            console.explain(paragraph)
        if not console.confirm("Have you looked, and do you want this machine's results to count?"):
            raise CliError("nothing was changed. The disputed tasks go on waiting.")
        waiting = hub.trust_referee()
    console.say(f"The hub goes on. {plural(waiting, 'disputed task')} will be executed again.")
    return FINE


# --- backup ---------------------------------------------------------------------------------------------


def backup(args: argparse.Namespace, console: Console) -> int:
    directory: Path = args.directory
    target: Path = args.target
    check_is_whole(directory)
    if target.is_dir():
        if args.every is not None:
            _back_up_for_ever(directory, target, args.every, args.keep, console)
        return _back_up_into(directory, target, args.keep, console)
    if args.keep is not None or args.every is not None:
        raise CliError(f"{target} is not a directory. --keep and --every need one, for several backups.")
    if target.exists():
        raise CliError(f"{target} exists already, and a backup should not replace another one. Choose a new name.")
    if not target.parent.is_dir():
        raise CliError(f"{target.parent} is not a directory.")
    return _back_up(directory, target, console)


def _back_up(directory: Path, target: Path, console: Console, *, explain: bool = True) -> int:
    try:
        contents = backups.make(directory, target, console.progress)
    except FileExistsError as exc:
        raise CliError(
            f"{target}.partial exists. Another backup is running, or one was interrupted; then delete it."
        ) from exc
    console.say(f"{target}  ({format_size(target.stat().st_size)})")
    console.say(
        f"Read again and found complete: {plural(contents.log_size, 'log entry', 'log entries')}, "
        f"{plural(contents.files, 'file')}."
    )
    if contents.missing:
        console.warn(
            f"{plural(len(contents.missing), 'file')} that this hub has published, such as {contents.missing[0]}, cannot be read "
            "from its disk any more. An earlier backup may have what is missing."
        )
        return BAD
    if explain:
        console.say(f"To restore it: csci hub restore {target} NEW-DIRECTORY")
        console.warn(
            "it contains the hub's private key, so keep it as safe as the hub itself. It is a snapshot: volunteers refuse a hub "
            "whose log got shorter, so restore only the newest one, and stop a hub before you move it to another computer."
        )
    return FINE


def _back_up_into(directory: Path, place: Path, keep: int | None, console: Console, *, explain: bool = True) -> int:
    """One more backup in ``place``. Older ones are deleted only once the new one is good."""
    status = _back_up(directory, place / backups.name_for(directory, time.time()), console, explain=explain)
    if status == FINE and keep is not None:
        for path in backups.rotate(directory, place, keep):
            console.say(f"Deleted {path}")
    return status


def _back_up_for_ever(directory: Path, place: Path, every: float, keep: int | None, console: Console) -> NoReturn:
    """Until somebody stops it. What goes wrong once may go well next time, and the hub's monitoring knows how old the last is."""
    while True:
        made = [when for when, _ in backups.existing(directory, place)]
        wait = max(made[0] + every - time.time(), 0.0) if made else 0.0
        if wait == 0:
            try:
                if _back_up_into(directory, place, keep, console, explain=False) == FINE:
                    continue
            except EXPLAINED as exc:
                console.fail(f"{explain(exc)}. Trying again in {format_duration(min(every, BACKUP_RETRY_SECONDS))}.")
            wait = min(every, BACKUP_RETRY_SECONDS)
        time.sleep(min(wait, 3600.0))  # a clock that is set does not change how long this sleeps


def restore(args: argparse.Namespace, console: Console) -> int:
    archive, directory = args.backup, args.directory
    seen = None if args.checkpoint is None else args.checkpoint.read_bytes()
    contents = backups.restore(archive, directory, seen, console.progress)
    console.say(f"Restored the hub {contents.hub} in {directory}")
    console.say(
        f"Its log has {plural(contents.log_size, 'entry', 'entries')}, and it has {plural(contents.files, 'file')}, all of which "
        "were compared with their digests."
    )
    console.say(f"Start it with csci hub serve {directory}, and with the options that it had before.")
    if contents.missing:
        console.warn(f"{plural(len(contents.missing), 'published file')} had been lost before the backup was made.")
    if seen is None:
        console.warn(
            "everything that happened after the backup is missing. If volunteers have been here since, they have seen a longer "
            "log and will refuse this hub. To find out, compare it with the newest checkpoint you can find, such as the file "
            "checkpoint in the hub's old directory: --checkpoint FILE."
        )
    return BAD if contents.missing else FINE
