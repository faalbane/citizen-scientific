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
import re
import shutil
import struct
import zipfile
import zlib
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from pathlib import Path
from typing import IO, Annotated, Any, Final, Literal, NamedTuple, TypeVar

from pydantic import ConfigDict, FailFast, Field, ValidationError

from csci.blobs import BlobStore
from csci.canonical import CanonicalError, digest_hex, parse_json
from csci.client import HubClient, printable
from csci.dag import GraphError, Plan, plan
from csci.evidence import AcceptEntry, parse_log_entry
from csci.model import MAX_NODES, CertificatePolicy, Digest, IdentityId, Manifest, Model, NodeId, at_most
from csci.paths import patiently
from csci.worker.witness import current_checkpoint

M = TypeVar("M", bound=Model)

MAX_BLOB_BYTES: Final = 2**30
MAX_LEAVES_BYTES: Final = 2**30  # 33 million log entries
MAX_JSON_BYTES: Final = 64 * 2**20  # as much as a hub accepts for a whole computation
_PIECE: Final = 2**20
_MEMBER_RE: Final = re.compile(
    r"\A(?:bundle\.json|manifest\.json|checkpoint|leaves|entries/(?:0|[1-9][0-9]{0,14})\.json|blobs/[0-9a-f]{64})\Z"
)

# --- the archive ----------------------------------------------------------------------------------------
# A zip file says most things twice and tolerates a lot, so two programs can find different things in the same one. Only one
# way to write a bundle is allowed, down to the last byte outside the compressed content.

_MEMBER: Final = struct.Struct("<4s2B4H3L2H")  # in front of every member, followed by its name
_ENTRY: Final = struct.Struct("<4s4B4H3L5H2L")  # for every member in the directory at the end, followed by its name
_FAR: Final = struct.Struct("<2HQ")  # behind that name, if the member begins beyond two gigabytes
_END64, _LOCATOR64 = struct.Struct("<4sQ2H2L4Q"), struct.Struct("<4sLQL")  # for large bundles
_END: Final = struct.Struct("<4s4H2LH")
_NEW_YEAR_1980: Final = (0, 1 << 5 | 1)  # time and date, always the same
_REGULAR_FILE: Final = (3, 0o644 << 16)  # a Unix file, whichever system this is
_MAX_16, _MAX_32 = 2**16 - 1, 2**32 - 1
_ZIP64_LIMIT: Final = 2**31 - 1
_REPACKED: Final = (
    "this file was changed or packed again after `csci export` wrote it, and other programs might find something else in it "
    "than csci does. Please get the original"
)


class _Member(NamedTuple):
    name: str
    method: int
    crc: int
    packed: int  # bytes in the file
    size: int

    def is_usual(self) -> bool:
        stored = self.method == zipfile.ZIP_STORED and self.packed == self.size
        return (stored or self.method == zipfile.ZIP_DEFLATED) and max(self.packed, self.size) <= _ZIP64_LIMIT

    def surroundings(self, position: int) -> tuple[bytes, bytes]:
        """What stands in front of this member if it begins at ``position``, and what about it in the directory."""
        name, far = self.name.encode("ascii"), position > _ZIP64_LIMIT
        about = (0, self.method, *_NEW_YEAR_1980, self.crc, self.packed, self.size, len(name))
        extra, version = (_FAR.pack(1, 8, position), 45) if far else (b"", 20)
        system, attributes = _REGULAR_FILE
        offset = _MAX_32 if far else position
        entry = _ENTRY.pack(b"PK\1\2", version, system, version, 0, *about, len(extra), 0, 0, 0, attributes, offset)
        return _MEMBER.pack(b"PK\3\4", 20, 0, *about, 0) + name, entry + name + extra


def _end_of_archive(count: int, size: int, start: int) -> bytes:
    """What follows a directory of ``count`` members and ``size`` bytes that begins at ``start``."""
    large = b""
    if count > _MAX_16 or size > _ZIP64_LIMIT or start > _ZIP64_LIMIT:
        large = _END64.pack(b"PK\6\6", _END64.size - 12, 45, 45, 0, 0, count, count, size, start)
        large += _LOCATOR64.pack(b"PK\6\7", 0, start + size, 1)
        count, size, start = min(count, _MAX_16), min(size, _MAX_32), min(start, _MAX_32)
    return large + _END.pack(b"PK\5\6", 0, 0, count, count, size, start, 0)


def write_archive(file: IO[bytes], members: Iterable[tuple[str, bytes]]) -> None:
    position, count, directory = 0, 0, bytearray()
    for count, (name, content) in enumerate(members, 1):  # noqa: B007 - needed afterwards
        packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        packed = packer.compress(content) + packer.flush()
        member = _Member(name, zipfile.ZIP_DEFLATED, zlib.crc32(content), len(packed), len(content))
        header, entry = member.surroundings(position)
        file.write(header)
        file.write(packed)
        directory += entry
        position += len(header) + len(packed)
    file.write(directory + _end_of_archive(count, len(directory), position))


# --- what is in it --------------------------------------------------------------------------------------


class BundleError(Exception):
    """The file is not a well-formed bundle."""


class BundleIndex(Model):
    schema_: Literal["csci/bundle/v1"] = Field(default="csci/bundle/v1", alias="schema")
    hub: IdentityId
    run: int = Field(ge=0)  # log index of the run entry
    nodes: Annotated[dict[NodeId, int], at_most(MAX_NODES)]  # task -> log index of its receipt
    retracted: Annotated[list[int], FailFast()]  # every retracted log index at the checkpoint's size


class Retractions(Model):
    """The hub's list of log entries that no longer stand."""

    retracted: Annotated[list[int], FailFast()]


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
    nodes: Annotated[list[_Task], FailFast()]
    next: int | None


def _entry_name(index: int) -> str:
    return f"entries/{index}.json"


def _blob_name(digest: str) -> str:
    return "blobs/" + digest_hex(digest)


def first_problem(error: ValidationError) -> str:
    """The first of a model's complaints, and where it is."""
    problem = error.errors(include_url=False, include_input=False)[0]
    where = ".".join(str(part) for part in problem["loc"])
    message = str(problem["msg"]).removeprefix("Value error, ")
    return f"{where[:200]}: {message}" if where else message


class Bundle:
    """Read access to a bundle, with nothing trusted beyond its shape."""

    def __init__(self, path: Path) -> None:
        self._file = path.open("rb")
        try:
            self._members, self._positions = self._listed()
        except BundleError:
            self._file.close()
            raise

    def close(self) -> None:
        self._file.close()

    def _listed(self) -> tuple[dict[str, _Member], dict[str, int]]:
        """The members by name, and where their content begins, provided that every program would find exactly these."""
        try:
            with zipfile.ZipFile(self._file) as archive:
                infos = archive.infolist()
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, OverflowError) as exc:
            raise BundleError(f"this file is not a bundle: {exc}") from exc
        members: dict[str, _Member] = {}
        for info in infos:
            name = info.orig_filename
            if _MEMBER_RE.match(name) is None:
                raise BundleError(f"unexpected file {name[:100]!r} in the bundle")
            members[name] = _Member(name, info.compress_type, info.CRC, info.compress_size, info.file_size)
        if len(members) != len(infos):
            raise BundleError("the bundle contains the same file twice")

        # Whatever the zip module made of the file: if writing down again what it found gives the same bytes, it is right.
        position, positions, directory = 0, {}, bytearray()
        for name, member in members.items():
            if not member.is_usual():
                raise BundleError(_REPACKED)
            header, entry = member.surroundings(position)
            if self._bytes_at(position, len(header)) != header:
                raise BundleError(_REPACKED)
            positions[name] = position + len(header)
            position = positions[name] + member.packed
            directory += entry
        rest = bytes(directory) + _end_of_archive(len(members), len(directory), position)
        if self._bytes_at(position, len(rest) + 1) != rest:
            raise BundleError(_REPACKED)
        return members, positions

    def _bytes_at(self, position: int, count: int) -> bytes:
        self._file.seek(position)
        return self._file.read(count)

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

    def _content(self, name: str, limit: int) -> Iterator[bytes]:
        """A member in pieces. In the end, nothing may be left over, neither of the content nor of the bytes in the file."""
        member = self._members.get(name)
        if member is None:
            raise BundleError(f"the bundle is incomplete: {name} is missing")
        if member.size > limit:
            raise BundleError(f"{name} is unreasonably large")
        size = crc = 0
        for piece in self._unpacked(member):
            size, crc = size + len(piece), zlib.crc32(piece, crc)
            if size > member.size:
                raise BundleError(_REPACKED)
            yield piece
        if (size, crc) != (member.size, member.crc):
            raise BundleError(f"{name} is damaged")

    def _unpacked(self, member: _Member) -> Iterator[bytes]:
        """At most a megabyte at a time, and one byte more in total than there should be."""
        self._file.seek(self._positions[member.name])
        packed, left, missing = b"", member.packed, member.size + 1
        if member.method == zipfile.ZIP_STORED:
            while piece := self._file.read(min(left, _PIECE)):
                left -= len(piece)
                yield piece
            return
        stream = zlib.decompressobj(-zlib.MAX_WBITS)
        while not stream.eof and missing > 0:
            if not packed:
                packed = self._file.read(min(left, _PIECE))
                left -= len(packed)
            try:
                piece = stream.decompress(packed, min(missing, _PIECE))
            except zlib.error as exc:
                raise BundleError(f"{member.name} is damaged: {exc}") from exc
            if not piece and len(stream.unconsumed_tail) == len(packed) and not stream.eof:
                raise BundleError(f"{member.name} is damaged: it ends too early")
            packed, missing = stream.unconsumed_tail, missing - len(piece)
            yield piece
        if left or packed or stream.unused_data:
            raise BundleError(_REPACKED)

    def read(self, name: str) -> bytes:
        return b"".join(self._content(name, MAX_LEAVES_BYTES if name == "leaves" else MAX_JSON_BYTES))

    def parse(self, name: str, build: Callable[[Any], M]) -> M:
        """What ``build``, the constructor of a model, makes of a JSON file, which must be written as it was signed."""
        data = self.read(name)
        try:
            document = build(parse_json(data.decode("utf-8")))
            as_signed = document.to_canonical()
        except (CanonicalError, UnicodeDecodeError) as exc:
            raise BundleError(f"{name} is malformed: {exc}") from exc
        except ValidationError as exc:
            raise BundleError(f"{name} is malformed: {first_problem(exc)}") from exc
        if data != as_signed:
            raise BundleError(f"{name} is malformed: it says something else, or in another way, than what was signed")
        return document

    def unpack_blobs(self, store: BlobStore) -> None:
        """Copy every blob into ``store``, which checks each against its name."""
        names = [name for name in self._members if name.startswith("blobs/")]
        needed, free = sum(self._members[name].size for name in names), shutil.disk_usage(store.root).free
        if needed > free:
            # Says nothing about the bundle, so it is not a BundleError.
            raise OSError(
                errno.ENOSPC, f"checking this bundle takes {needed} bytes, and {free} are free", str(store.root)
            )
        for name in names:
            digest = "sha256:" + name.removeprefix("blobs/")
            store.put_stream(self._content(name, MAX_BLOB_BYTES), digest, self._members[name].size)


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
        with unfinished.open("wb") as file:
            write_archive(
                file,
                (
                    (name, content if isinstance(content, bytes) else scratch.get(content))
                    for name, content in members.items()
                ),
            )
        patiently(lambda: unfinished.replace(output))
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
    leaves = client.get(f"/v1/log/leaves/{checkpoint.size}", MAX_LEAVES_BYTES)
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
