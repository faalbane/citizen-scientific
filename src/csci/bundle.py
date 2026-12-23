"""One file with everything needed to check a finished computation, for example next to a paper.

A bundle is a zip archive with exactly these members:

* ``bundle.json``: which run this is and which log entry backs each task;
* ``manifest.json``: the computation as the scientist submitted it;
* ``checkpoint``: the hub's signed commitment to its whole log;
* ``leaves``: the hash of every log entry, which together must produce the checkpoint's root;
* ``entries/<index>.json``: the log entries this run relies on;
* ``blobs/<sha256>``: kernels, inputs and outputs.

Hubs serve all of this publicly, so anybody can make a bundle of any run; no cooperation from the operator is needed.

Whoever is told that a bundle is fine will believe everything they find in it. So nothing may be in there that was not
checked, and no other program may find something else in the file than csci does. Anything unusual is refused.
"""

from __future__ import annotations

import errno
import os
import re
import shutil
import stat
import struct
import zipfile
import zlib
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import IO, Any, Final, Literal, TypeVar

from pydantic import ConfigDict, Field, ValidationError

from csci.blobs import BlobStore
from csci.canonical import CanonicalError, digest_hex, parse_json
from csci.client import HubClient, printable
from csci.dag import GraphError, Plan, plan
from csci.evidence import AcceptEntry, parse_log_entry
from csci.model import MAX_NODES, CertificatePolicy, Digest, IdentityId, Manifest, Model, NodeId
from csci.worker.witness import current_checkpoint

T = TypeVar("T")

MAX_BLOB_BYTES: Final = 2**30
MAX_LEAVES_BYTES: Final = 256 * 2**20  # eight million log entries
MAX_JSON_BYTES: Final = 64 * 2**20  # as much as a hub accepts for a whole computation
_MEMBER_RE: Final = re.compile(
    r"\A(?:bundle\.json|manifest\.json|checkpoint|leaves|entries/(?:0|[1-9][0-9]{0,14})\.json|blobs/[0-9a-f]{64})\Z"
)
_EPOCH: Final = (1980, 1, 1, 0, 0, 0)
# In front of every member, followed by its name: magic, version, flags, method, time, date, CRC, compressed size, size,
# length of the name, length of the extra fields.
_HEADER: Final = struct.Struct("<4s5H3I2H")
_END_BYTES: Final = 22  # the record at the end of a zip file without a comment
_ZIP64_OFFSET: Final = b"\x01\x00\x08\x00"  # the one extra field csci needs: where a member beyond 2 GiB begins


class BundleError(Exception):
    """The file is not a well-formed bundle."""


class BundleIndex(Model):
    schema_: Literal["csci/bundle/v1"] = Field(default="csci/bundle/v1", alias="schema")
    hub: IdentityId
    run: int = Field(ge=0)  # log index of the run entry
    nodes: dict[NodeId, int]  # task -> log index of its receipt
    retracted: list[int]  # every retracted log index at the checkpoint's size


class Retractions(Model):
    """The hub's list of log entries that no longer stand."""

    retracted: list[int]


class _Answer(Model):
    """The part of a hub's JSON answer that matters here."""

    model_config = ConfigDict(extra="ignore")


class _Run(_Answer):
    state: str
    log_index: int
    manifest: Digest


class _Task(_Answer):
    id: NodeId
    receipt: int


class _Page(_Answer):
    nodes: list[_Task]
    next: int | None


def _entry_name(index: int) -> str:
    return f"entries/{index}.json"


def _blob_name(digest: str) -> str:
    return "blobs/" + digest_hex(digest)


def first_problem(error: ValidationError) -> str:
    """The first of a model's complaints, and where it is."""
    if error.error_count() > 100_000:
        return "nearly everything about it is wrong"  # a list of what exactly would fill this computer's memory
    problem = error.errors(include_url=False, include_input=False)[0]
    where = ".".join(str(part) for part in problem["loc"])
    message = str(problem["msg"]).removeprefix("Value error, ")
    return f"{where[:200]}: {message}" if where else message


class Bundle:
    """Read access to a bundle, with nothing trusted beyond its shape."""

    def __init__(self, path: Path) -> None:
        self._file = path.open("rb")
        try:
            self._zip = self._opened()
            self._members = self._listed()
        except BundleError:
            self._file.close()
            raise

    def close(self) -> None:
        self._zip.close()
        self._file.close()

    def _opened(self) -> zipfile.ZipFile:
        try:
            return zipfile.ZipFile(self._file)
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, OverflowError) as exc:
            raise BundleError(f"this file is not a bundle: {exc}") from exc

    def _listed(self) -> dict[str, zipfile.ZipInfo]:
        """The members by name, provided that every program that can read zip files would find exactly these.

        We look up members in the list at the end of the file. Others read from the beginning, and could find something
        there that is not on the list. Members written back to back, as by :func:`export_bundle`, leave no room for that.
        """
        infos = self._zip.infolist()
        for info in infos:
            if _MEMBER_RE.match(info.orig_filename) is None:
                raise BundleError(f"unexpected file {info.orig_filename[:100]!r} in the bundle")
        members = {info.orig_filename: info for info in infos}
        if len(members) != len(infos):
            raise BundleError("the bundle contains the same file twice")
        position, intact = 0, True
        for info in sorted(infos, key=lambda info: info.header_offset):
            intact = intact and info.header_offset == position and _is_plain(info) and self._has_header(info)
            position += _HEADER.size + len(info.orig_filename) + info.compress_size
        self._file.seek(-_END_BYTES, os.SEEK_END)
        end = self._file.read()
        if not intact or position != self._zip.start_dir or end[:4] != b"PK\x05\x06" or end[-2:] != b"\0\0":
            raise BundleError(
                "this file was changed or packed again after `csci export` wrote it, and other programs might find "
                "something else in it than csci does. Please get the original"
            )
        return members

    def _has_header(self, info: zipfile.ZipInfo) -> bool:
        """Whether what stands in front of a member is what the list at the end says about it."""
        name = info.orig_filename.encode("ascii")
        self._file.seek(info.header_offset)
        header = self._file.read(_HEADER.size + len(name))
        if len(header) < _HEADER.size or not header.endswith(name):
            return False
        magic, _, flags, method, _, _, *sizes = _HEADER.unpack(header[: _HEADER.size])
        expected = [info.CRC, info.compress_size, info.file_size, len(name), 0]
        return (magic, flags, method) == (b"PK\x03\x04", 0, info.compress_type) and sizes == expected

    # --- contents --------------------------------------------------------------------------------------

    @property
    def entry_indexes(self) -> list[int]:
        return sorted(int(name[8:-5]) for name in self._members if name.startswith("entries/"))

    def check_complete(self, entries: Collection[int], blobs: Collection[str]) -> None:
        """Make sure that the bundle holds these entries and blobs, and nothing that nobody would have looked at."""
        expected = {"bundle.json", "manifest.json", "checkpoint", "leaves"}
        expected |= {_entry_name(index) for index in entries} | {_blob_name(digest) for digest in blobs}
        if missing := sorted(expected - self._members.keys()):
            raise BundleError(f"the bundle is incomplete: {missing[0]} is missing")
        if stray := sorted(self._members.keys() - expected):
            raise BundleError(f"the bundle contains {stray[0]}, which has nothing to do with this computation")

    @contextmanager
    def _open(self, name: str, limit: int) -> Iterator[tuple[IO[bytes], int]]:
        """A member, and the most it can contain: the zip module never returns more than a member declares."""
        info = self._members.get(name)
        if info is None:
            raise BundleError(f"the bundle is incomplete: {name} is missing")
        if info.file_size > limit:
            raise BundleError(f"{name} is unreasonably large")
        try:
            with self._zip.open(info) as member:
                yield member, info.file_size
        except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
            raise BundleError(f"{name} is damaged: {exc}") from exc

    def read(self, name: str) -> bytes:
        with self._open(name, MAX_LEAVES_BYTES if name == "leaves" else MAX_JSON_BYTES) as (member, size):
            return member.read(size + 1)

    def json(self, name: str) -> Any:
        try:
            return parse_json(self.read(name).decode("utf-8"))
        except (CanonicalError, UnicodeDecodeError) as exc:
            raise BundleError(f"{name} is malformed: {exc}") from exc

    def parse(self, name: str, build: Callable[[Any], T]) -> T:
        """What ``build``, the constructor of a model, makes of a JSON file."""
        try:
            return build(self.json(name))
        except ValidationError as exc:
            raise BundleError(f"{name} is malformed: {first_problem(exc)}") from exc

    def unpack_blobs(self, store: BlobStore) -> None:
        """Copy every blob into ``store``, which checks each against its name."""
        names = [name for name in self._members if name.startswith("blobs/")]
        needed, free = sum(self._members[name].file_size for name in names), shutil.disk_usage(store.root).free
        if needed > free:
            # Says nothing about the bundle, so it is not a BundleError.
            raise OSError(
                errno.ENOSPC, f"checking this bundle takes {needed} bytes, and {free} are free", str(store.root)
            )
        for name in names:
            with self._open(name, MAX_BLOB_BYTES) as (member, size):
                digest = "sha256:" + name.removeprefix("blobs/")
                store.put_stream(iter(partial(member.read, 1 << 20), b""), digest, size)


def _is_plain(info: zipfile.ZipInfo) -> bool:
    """Whether a member is a regular file: no link, no password, no comment, no second name in an extra field."""
    return (
        info.flag_bits == 0
        and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
        and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG)
        and not info.comment
        and (not info.extra or (len(info.extra) == 12 and info.extra.startswith(_ZIP64_OFFSET)))
    )


def needed_blobs(graph: Plan, receipts: Mapping[str, AcceptEntry]) -> set[str]:
    """Everything required to run any task or checker again, plus the final results."""
    needed = graph.manifest.blobs()
    for name, node in graph.nodes.items():
        unit, outcome = receipts[name].unit, receipts[name].outcome
        needed |= set(unit.files.values())
        if isinstance(node.policy, CertificatePolicy) or not graph.children[name]:
            needed |= set(outcome.outputs.values())
    return needed


# --- writing --------------------------------------------------------------------------------------------


def export_bundle(
    client: HubClient, run: str, output: Path, scratch: BlobStore, on_progress: Callable[[str], None] = lambda _: None
) -> None:
    """Collect a finished run from its hub into the file ``output``.

    This does not judge what the hub says. Checking the finished file is the job of :mod:`csci.verify`.
    """
    try:
        members = _collect(client, run, scratch, on_progress)
    except (ValidationError, CanonicalError, GraphError) as exc:
        reason = first_problem(exc) if isinstance(exc, ValidationError) else str(exc)
        raise BundleError(f"the hub's answers do not make sense: {printable(reason)}") from exc
    unfinished = output.with_name(output.name + ".partial")
    try:
        with zipfile.ZipFile(unfinished, "w") as archive:
            for name, content in members.items():
                info = zipfile.ZipInfo(name, _EPOCH)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system, info.external_attr = 3, 0o644 << 16  # a Unix file, whichever system this is
                archive.writestr(info, content if isinstance(content, bytes) else scratch.get(content))
        unfinished.replace(output)
    finally:
        unfinished.unlink(missing_ok=True)


def _collect(
    client: HubClient, run: str, scratch: BlobStore, on_progress: Callable[[str], None]
) -> dict[str, bytes | str]:
    """The members of the bundle: their content, or for blobs the digest under which ``scratch`` has it."""
    summary = _Run.from_wire(client.get_json(f"/v1/runs/{run}"))
    if summary.state != "succeeded":
        raise BundleError(f"run {run} is {printable(summary.state, 40)}; only succeeded runs can be exported")
    receipts = _receipts(client, run)

    on_progress("reading the hub's log")
    note, checkpoint = current_checkpoint(client)
    index = BundleIndex(
        hub=client.hub,
        run=summary.log_index,
        nodes=receipts,
        retracted=Retractions.from_wire(client.get_json(f"/v1/log/retracted/{checkpoint.size}")).retracted,
    )
    leaves = client.get(f"/v1/log/leaves/{checkpoint.size}")
    entries = {number: client.get(f"/v1/log/entries/{number}") for number in {summary.log_index, *receipts.values()}}

    client.download(summary.manifest, scratch, MAX_JSON_BYTES)
    manifest = scratch.get(summary.manifest)
    graph = plan(Manifest.from_json(manifest))
    if receipts.keys() != graph.nodes.keys():
        raise BundleError("the hub's list of receipts does not match the tasks of the computation")
    accepted = {}
    for node, number in receipts.items():
        entry = parse_log_entry(parse_json(entries[number]))
        if not isinstance(entry, AcceptEntry):
            raise BundleError(f"the hub's log entry for task {node} is not a receipt")
        accepted[node] = entry
    blobs = sorted(needed_blobs(graph, accepted))
    for count, digest in enumerate(blobs, 1):
        if digest not in scratch:
            on_progress(f"downloading file {count} of {len(blobs)}")
            client.download(digest, scratch, MAX_BLOB_BYTES)

    return {
        "bundle.json": index.to_canonical(),
        "manifest.json": manifest,
        "checkpoint": note,
        "leaves": leaves,
        **{_entry_name(number): entries[number] for number in sorted(entries)},
        **{_blob_name(digest): digest for digest in blobs},
    }


def _receipts(client: HubClient, run: str) -> dict[str, int]:
    """The log index behind the result of every task."""
    receipts: dict[str, int] = {}
    offset: int | None = 0
    while offset is not None:
        page = _Page.from_wire(client.get_json(f"/v1/runs/{run}/nodes/{offset}"))
        receipts |= {task.id: task.receipt for task in page.nodes}
        if page.next is not None and not offset < page.next < MAX_NODES:
            raise BundleError("the hub's list of tasks has no end")
        offset = page.next
    return receipts
