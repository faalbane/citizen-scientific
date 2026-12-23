"""The file itself: zip archives and JSON documents that are not what they seem."""

from __future__ import annotations

import errno
import io
import random
import shutil
import stat
import struct
import tracemalloc
import warnings
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

import pytest

from csci.blobs import BlobStore
from csci.bundle import Bundle, BundleError, _end_of_archive, _Member, export_bundle, write_archive
from csci.canonical import digest_bytes, digest_hex
from csci.verify import verify_bundle
from tests.evidence.conftest import Bench
from tests.evidence.forge import HUB, Forge, Members, Parts, Served, chain, factoring, pack

REPACKED = "changed or packed again after `csci export` wrote it"


@pytest.fixture
def parts() -> Parts:
    return Forge().run(chain(2))


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "tricky.zip"


def member(name: str, **fields: object) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system, info.external_attr = 3, 0o644 << 16
    for field, value in fields.items():
        setattr(info, field, value)
    return info


def replace_member(parts: Parts, info: zipfile.ZipInfo, path: Path) -> Path:
    return pack(path, [(info if name == info.filename else name, data) for name, data in parts.members()])


# --- names ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "/etc/passwd",
        "../manifest.json",
        "blobs/../../x",
        "blobs/",
        "Manifest.json",
        "manifest.json ",
        "blobs/" + "A" * 64,
        "blobs/" + "0" * 63,
        "entries/01.json",
        "entries/-1.json",
        "entries/1e3.json",
        "entries/\u0661.json",
        "entries/" + "9" * 16 + ".json",
        "\x1b[2J",
        "x" * 5000,
    ],
)
def test_strange_names(bench: Bench, parts: Parts, path: Path, name: str) -> None:
    report = bench.verify(pack(path, [*parts.members(), (name, b"")]))
    assert report.problems[0].startswith("unexpected file ")


def test_a_name_that_some_programs_cut_off(bench: Bench, parts: Parts, path: Path) -> None:
    members = [(name + "?.txt" if name == "manifest.json" else name, data) for name, data in parts.members()]
    path.write_bytes(pack(path, members).read_bytes().replace(b"manifest.json?.txt", b"manifest.json\0.txt"))
    assert bench.verify(path).problems == [r"unexpected file 'manifest.json\x00.txt' in the bundle"]


def test_the_same_name_twice(bench: Bench, parts: Parts, path: Path) -> None:
    forged = Forge().run(factoring()).members()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for name, data in forged[:4]:
            report = bench.verify(pack(path, [*parts.members(), (name, data)]))
            assert report.problems == ["the bundle contains the same file twice"]


def test_missing_members(bench: Bench, parts: Parts, path: Path) -> None:
    members = parts.members()
    for name, _ in members[:4]:
        report = bench.verify(pack(path, [item for item in members if item[0] != name]))
        assert report.problems == [f"the bundle is incomplete: {name} is missing"]


# --- files that another program would read differently ----------------------------------------------------


def with_field(name: str, offset: int, value: bytes) -> Callable[[bytes], bytes]:
    """Overwrite part of a member's entry in the list at the end of the archive."""

    def edit(data: bytes) -> bytes:
        entry = data.rindex(b"PK\x01\x02", 0, data.rindex(name.encode())) + offset
        return data[:entry] + value + data[entry + len(value) :]

    return edit


def hide_between(data: bytes) -> bytes:
    """A member in front of the list of members, but not on it."""
    start = data.index(b"PK\x01\x02")
    hidden = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 33, 0, 0, 0, 1, 0) + b"x"
    end = len(data) - 22
    moved = struct.pack("<I", start + len(hidden))
    return data[:start] + hidden + data[start : end + 16] + moved + data[end + 20 :]


def rebuilt(name: str, change: Callable[[bytes], tuple[int, int, int, bytes]]) -> Callable[[bytes], bytes]:
    """The archive with other content for one member: method, checksum, declared size and the bytes in the file.

    Everything around it is as it should be, so that only the content can give it away.
    """

    def edit(data: bytes) -> bytes:
        out, directory = bytearray(), bytearray()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            for info in infos:
                start = info.header_offset + 30 + len(info.filename)
                packed = data[start : start + info.compress_size]
                method, crc, size = info.compress_type, info.CRC, info.file_size
                if info.filename == name:
                    method, crc, size, packed = change(archive.read(info))
                header, entry = _Member(info.filename, method, crc, len(packed), size).surroundings(len(out))
                out += header + packed
                directory += entry
        return bytes(out + directory + _end_of_archive(len(infos), len(directory), len(out)))

    return edit


def deflated(data: bytes, last: bool = True) -> bytes:
    packer = zlib.compressobj(wbits=-15)
    return packer.compress(data) + packer.flush(zlib.Z_FINISH if last else zlib.Z_FULL_FLUSH)


def two_directories(forged: bytes) -> Callable[[bytes], bytes]:
    """The record for large archives leads to the honest directory, and the one for small archives to a forged one."""

    def edit(honest: bytes) -> bytes:
        directory = honest.index(b"PK\1\2")
        count, size = struct.unpack("<HI", honest[-12:-6])
        large = struct.pack("<4sQ2H2L4Q", b"PK\6\6", 44, 45, 45, 0, 0, count, count, size, directory)
        large += struct.pack("<4sLQL", b"PK\6\7", 0, directory + size, 1)
        # The forged archive goes in between, and its own end record comes last.
        moved = struct.pack("<I", directory + size + struct.unpack("<I", forged[-6:-2])[0])
        return honest[: directory + size] + forged[:-22] + large + forged[-22:-6] + moved + b"\0\0"

    return edit


LARGE = struct.pack("<I", 2**32 - 16)
AMBIGUOUS: dict[str, Callable[[bytes], bytes]] = {
    "data after the end": lambda data: data + b"more",
    "data before the beginning": lambda data: b"#!/bin/sh\n" + data,
    "another archive in front": lambda data: data + data,
    "a comment": lambda data: data[:-2] + b"\x04\x00more",
    "a hidden member": hide_between,
    "a password": with_field("leaves", 8, b"\x01"),
    "a name in another alphabet": with_field("leaves", 8, b"\x00\x08"),
    "an unknown compression method": with_field("leaves", 10, b"\x63"),
    "a member that overlaps the next": with_field("leaves", 20, LARGE),
    "a size that its own header does not confirm": with_field("leaves", 24, b"\x01"),
    "a checksum that its own header does not confirm": with_field("leaves", 16, b"\x01"),
    "a symbolic link": with_field("manifest.json", 38, struct.pack("<I", (stat.S_IFLNK | 0o777) << 16)),
    "a device": with_field("manifest.json", 38, struct.pack("<I", (stat.S_IFBLK | 0o777) << 16)),
    "another time": with_field("manifest.json", 12, b"\x01"),
    "another disk": with_field("manifest.json", 34, b"\x01"),
    "another system": with_field("manifest.json", 5, b"\x00"),
    "another number of members": lambda data: data[:-14] + b"\x01\x00" + data[-12:],
    "another number of disks": lambda data: data[:-18] + b"\x01" + data[-17:],
    "a second directory": lambda data: two_directories(data)(data),
    # Java reads as much as is there. Others say that something is wrong, and unpack it nevertheless.
    "more in a stored member than it says": rebuilt(
        "checkpoint", lambda data: (0, zlib.crc32(data), len(data), data + b"erratum: ...")
    ),
    "less in a stored member than it says": rebuilt(
        "checkpoint", lambda data: (0, zlib.crc32(data), len(data), data[:-1])
    ),
    "bytes behind the compressed content": rebuilt(
        "checkpoint", lambda data: (8, zlib.crc32(data), len(data), deflated(data) + b"erratum: ...")
    ),
    "a second compressed content": rebuilt(
        "checkpoint", lambda data: (8, zlib.crc32(data), len(data), deflated(data) + deflated(b"erratum: ..."))
    ),
    "more compressed content than it says": rebuilt(
        "checkpoint", lambda data: (8, zlib.crc32(data), len(data), deflated(data + b"erratum: ..."))
    ),
}
DAMAGED: dict[str, Callable[[bytes], bytes]] = {
    "less compressed content than it says": rebuilt(
        "checkpoint", lambda data: (8, zlib.crc32(data), len(data), deflated(data[:-1]))
    ),
    "compressed content without an end": rebuilt(
        "checkpoint", lambda data: (8, zlib.crc32(data), len(data), deflated(data, last=False))
    ),
    "another checksum": rebuilt("checkpoint", lambda data: (8, zlib.crc32(data) ^ 1, len(data), deflated(data))),
    "another checksum of a stored member": rebuilt(
        "checkpoint", lambda data: (0, zlib.crc32(data) ^ 1, len(data), data)
    ),
    "nothing at all": rebuilt("checkpoint", lambda data: (8, zlib.crc32(data), len(data), b"")),
    "no compressed content": rebuilt("checkpoint", lambda data: (8, zlib.crc32(data), len(data), b"\xff" * 9)),
}


@pytest.mark.parametrize("trick", AMBIGUOUS)
def test_archives_that_other_programs_read_differently(bench: Bench, parts: Parts, path: Path, trick: str) -> None:
    honest = parts.write(path).read_bytes()
    path.write_bytes(AMBIGUOUS[trick](honest))
    assert REPACKED in bench.verify(path).problems[0]
    path.write_bytes(honest)
    assert verify_bundle(path).verdict == "proven", "the test itself broke nothing else"


@pytest.mark.parametrize("trick", DAMAGED)
def test_content_that_is_not_what_the_archive_says(bench: Bench, parts: Parts, path: Path, trick: str) -> None:
    path.write_bytes(DAMAGED[trick](parts.write(path).read_bytes()))
    assert bench.verify(path).problems[0].startswith(("checkpoint is damaged", "this file was changed"))


def test_members_that_are_not_compressed(bench: Bench, parts: Parts, path: Path) -> None:
    """Nobody gains anything from refusing them."""
    data = parts.write(path).read_bytes()
    for name, _ in parts.members():
        data = rebuilt(name, lambda content: (0, zlib.crc32(content), len(content), content))(data)
    path.write_bytes(data)
    assert verify_bundle(path).verdict == "proven"


def test_sizes_that_do_not_fit_into_their_fields(bench: Bench, parts: Parts, path: Path) -> None:
    members = [(member("leaves", extra=struct.pack("<2H2Q", 1, 16, 2**40, 2**40)), b"")]
    data = pack(path, [*members, *(item for item in parts.members() if item[0] != "leaves")]).read_bytes()
    entry = data.index(b"PK\1\2")
    path.write_bytes(data[: entry + 20] + b"\xff" * 8 + data[entry + 28 :])
    assert REPACKED in bench.verify(path).problems[0]


@pytest.mark.parametrize(
    "info",
    [
        member("leaves", compress_type=zipfile.ZIP_BZIP2),
        member("leaves", compress_type=zipfile.ZIP_LZMA),
        member("leaves", comment=b"see also leaves2"),
        # Info-ZIP and others prefer the name in this field: "manifest.json" for what we would call "leaves".
        member("leaves", extra=struct.pack("<HHBL", 0x7075, 18, 1, 0x8C5D1D5E) + b"manifest.json"),
        member("leaves", extra=struct.pack("<HH", 0x5455, 0)),
    ],
    ids=["bzip2", "lzma", "comment", "second name", "time stamps"],
)
def test_unusual_members(bench: Bench, parts: Parts, path: Path, info: zipfile.ZipInfo) -> None:
    assert REPACKED in bench.verify(replace_member(parts, info, path)).problems[0]


def two_members(first: bytes, size: int, second: bytes, comment: bytes = b"") -> bytes:
    """An archive of just one member of ``size`` bytes, whose list mentions another one right behind it."""
    header = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 33, 0, size, size, len(first), 0) + first
    listed = b"".join(
        struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 0, 0, 0, 33, 0, n, n, len(name), 0, 0, 0, 0, 0, offset) + name
        for name, n, offset in ((first, size, 0), (second, 0, len(header) + size))
    )
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 2, 2, len(listed), len(header), len(comment))
    return header + listed + end + comment


def test_headers_that_point_out_of_the_file(bench: Bench, path: Path) -> None:
    path.write_bytes(two_members(b"leaves", 10**6, b"checkpoint"))
    assert REPACKED in bench.verify(path).problems[0]
    # The second header would begin ten bytes before the end, where there is room for little more than its name.
    lists_and_end = len(two_members(b"checkpoint", 0, b"leaves")) - len(b"checkpoint") - 30
    path.write_bytes(two_members(b"checkpoint", lists_and_end, b"leaves", comment=b"....leaves"))
    assert REPACKED in bench.verify(path).problems[0]


def test_things_that_are_no_archive(bench: Bench, parts: Parts, path: Path) -> None:
    data = parts.write(path).read_bytes()
    for content in (b"", b"PK", b"%PDF-1.7", data[: len(data) // 2], data[:-1], data[10:]):
        path.write_bytes(content)
        assert bench.verify(path).verdict == "failed"
    path.write_bytes(b"PK\x05\x06" + bytes(18))
    assert "incomplete" in bench.verify(path).problems[0]
    with pytest.raises(OSError, match="No such file"):  # which is not the bundle's fault
        verify_bundle(path.with_name("elsewhere.zip"))


# --- sizes --------------------------------------------------------------------------------------------------


def test_a_bomb_is_not_unpacked(bench: Bench, parts: Parts, path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever says that it is too large is not even looked at."""
    for limit in ("MAX_JSON_BYTES", "MAX_LEAVES_BYTES", "MAX_BLOB_BYTES"):
        monkeypatch.setattr(f"csci.bundle.{limit}", 10**6)
    zeros = bytes(10**6 + 1)
    for name in ("bundle.json", "checkpoint", "leaves", "entries/1.json", "manifest.json"):
        members = [(item, zeros if item == name else data) for item, data in parts.members()]
        assert bench.verify(pack(path, members)).problems == [f"{name} is unreasonably large"]
    largest = max(parts.blobs, key=lambda digest: len(parts.blobs[digest]))
    parts.blobs[largest] = zeros
    assert bench.verify(parts).problems == [f"blobs/{digest_hex(largest)} is unreasonably large"]


def test_a_bomb_that_says_it_is_small(parts: Parts, path: Path) -> None:
    """Both places that state the size say 100 bytes. No more than that is ever unpacked."""
    others = [item for item in parts.members() if item[0] != "leaves"]
    data = pack(path, [*others, ("leaves", bytes(3 * 10**7))]).read_bytes()
    header, entry = data.rindex(b"PK\x03\x04", 0, data.index(b"PK\x01\x02")), data.rindex(b"PK\x01\x02")
    small = struct.pack("<I", 100)
    path.write_bytes(data[: header + 22] + small + data[header + 26 : entry + 24] + small + data[entry + 28 :])
    with closing(Bundle(path)) as bundle:
        tracemalloc.start()
        try:
            with pytest.raises(BundleError, match="changed or packed again"):
                bundle.read("leaves")
            assert tracemalloc.get_traced_memory()[1] < 10**6
        finally:
            tracemalloc.stop()


def test_saying_no_to_a_million_mistakes_takes_no_time(bench: Bench, parts: Parts, path: Path) -> None:
    """Listing them all would take more memory than most computers have, if somebody filled the whole document with them."""
    nodes = b",".join(b'"!%d":0' % number for number in range(100_001))
    document = dict(parts.members())["bundle.json"].replace(b'"nodes":{', b'"nodes":{' + nodes + b",")
    report = bench.verify(with_document(parts, path, "bundle.json", document))
    there = 100_001 + len(parts.manifest["nodes"])
    assert report.problems == [f"bundle.json is malformed: nodes: there are {there}, and at most 50000 are allowed"]
    document = dict(parts.members())["bundle.json"].replace(b'"retracted":[', b'"retracted":[' + b"[]," * 10**6 + b"0")
    report = bench.verify(with_document(parts, path, "bundle.json", document))
    assert report.problems == ["bundle.json is malformed: retracted.0: Input should be a valid integer"]


def test_a_full_disk_is_nobodys_fault(parts: Parts, path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    needed = sum(map(len, parts.blobs.values()))
    usage = shutil.disk_usage(path.parent)
    monkeypatch.setattr("shutil.disk_usage", lambda _: usage._replace(free=needed - 1))
    with pytest.raises(OSError, match=f"takes {needed} bytes, and {needed - 1} are free") as caught:
        verify_bundle(parts.write(path))
    assert caught.value.errno == errno.ENOSPC


def test_bundles_beyond_two_gigabytes(bench: Bench, path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Such archives need an extra field for the position of a member. Tested with a smaller limit instead."""
    parts = Forge().run(chain(6))
    limit = 2 * max(len(data) for _, data in parts.members())
    monkeypatch.setattr("zipfile.ZIP64_LIMIT", limit)
    monkeypatch.setattr("csci.bundle._ZIP64_LIMIT", limit)
    with zipfile.ZipFile(parts.write(path)) as archive:
        assert any(info.extra for info in archive.infolist())
    assert bench.verify(parts).verdict == "proven"
    assert archive_by_csci(parts.members()) == path.read_bytes()


# --- documents ----------------------------------------------------------------------------------------------

DOCUMENTS = ("bundle.json", "manifest.json", "entries/0.json", "entries/1.json")


def with_document(parts: Parts, path: Path, name: str, content: bytes) -> Path:
    return pack(path, [(item, content if item == name else data) for item, data in parts.members()])


@pytest.mark.parametrize("name", DOCUMENTS)
def test_malformed_documents(bench: Bench, parts: Parts, path: Path, name: str) -> None:
    honest = dict(parts.members())[name]
    for content in (
        honest[:-1] + b',"x":1,"x":2}',
        honest[:-1] + b',"x":0.5}',
        honest[:-1] + b',"x":1e3}',
        honest[:-1] + b',"x":NaN}',
        honest[:-1] + b',"x":' + b"9" * 5000 + b"}",
        honest[:-1] + b',"x":' + b"9" * 400 + b"}",
        honest[:-1] + b',"\\u001b]0;owned\\u0007":1}',
        honest[:-1] + b',"' + b"k" * 10**5 + b'":1}',
        honest[:-1],
        honest + honest,
        honest.decode().encode("utf-16"),
        b"\xef\xbb\xbf" + honest,
        b"[" * 100_000,
        b'{"a":' * 100_000,
        b"[]",
        b"null",
        b'"x"',
        b"\xff",
        b"",
    ):
        report = bench.verify(with_document(parts, path, name, content))
        assert report.problems[0].startswith(f"{name} is malformed: "), content[-80:]
        assert len(report.problems[0]) <= 500


@pytest.mark.parametrize(
    ("name", "old", "new"),
    [
        ("bundle.json", b'"run":0', b'"run":"0"'),
        ("bundle.json", b'"run":0', b'"run":false'),
        ("bundle.json", b'"t0":1', b'"t0":true'),
        ("bundle.json", b'"t0":1', b'"\\u001b[31mt0":1'),
        ("bundle.json", b'"retracted":[]', b'"retracted":{}'),
        ("bundle.json", b"csci/bundle/v1", b"csci/bundle/v2"),
        ("manifest.json", b'"title":"A chain of tasks"', b'"title":"\\u001b[2Jowned"'),
        ("manifest.json", b'"title":"A chain of tasks"', b'"title":"\\u202egnp.txt"'),
        ("manifest.json", b'"title":"A chain of tasks"', b'"title":"\\ud800"'),
        ("manifest.json", b'"id":"t0"', b'"id":"../t0"'),
        ("entries/1.json", b'"quorum":2', b'"quorum":0'),
        ("entries/1.json", b'"exit_code":0', b'"exit_code":false'),
        ("entries/1.json", b'"kind":"accept"', b'"kind":"approve"'),
        ("entries/1.json", b'"in/b":', b'"in/../b":'),
    ],
)
def test_values_of_the_wrong_kind(bench: Bench, parts: Parts, path: Path, name: str, old: bytes, new: bytes) -> None:
    honest = dict(parts.members())[name]
    assert old in honest
    report = bench.verify(with_document(parts, path, name, honest.replace(old, new, 1)))
    assert report.problems[0].startswith(f"{name} is malformed: ")


# --- anything at all ----------------------------------------------------------------------------------------


def damage(data: bytes, rng: random.Random) -> bytes:
    """What a bad disk, a bad connection or a bad person might do."""
    result = bytearray(data)
    headers = [position for position in range(len(data)) if data[position : position + 2] == b"PK"]
    for _ in range(rng.choice([1, 1, 1, 3])):
        near = rng.choice(headers) + rng.randrange(60)
        at = min(rng.choice([rng.randrange(len(data)), near]), len(result) - 1)
        length = rng.choice([1, 2, 4, 30])
        kind = rng.randrange(6)
        if kind == 0:
            result[at] ^= 1 << rng.randrange(8)
        elif kind == 1:
            result[at] = rng.choice([0, 1, 127, 128, 255])
        elif kind == 2:
            result[at : at + length] = b"\xff" * length
        elif kind == 3:
            del result[at : at + length]
        elif kind == 4:
            result[at:at] = rng.randbytes(length)
        else:
            source = rng.randrange(len(result))
            result[at : at + length] = result[source : source + length]
    return bytes(result)


def content_of(path: Path) -> Members:
    with zipfile.ZipFile(path) as archive:
        return sorted((name, archive.read(name)) for name in archive.namelist())


def test_random_damage(path: Path, parts: Parts) -> None:
    """Never a traceback, and never a good word for anything but the honest content."""
    honest = parts.write(path).read_bytes()
    truth, rng, verdicts = content_of(path), random.Random(1), Counter[str]()
    for _ in range(600):
        path.write_bytes(damage(honest, rng))
        report = verify_bundle(path, hub_key=HUB.id, replay=0)
        verdicts[report.verdict] += 1
        assert all(problem.isprintable() for problem in report.problems)
        assert report.verdict == "failed" or content_of(path) == truth
        if report.verdict != "failed":
            assert path.read_bytes() == honest, "not one byte may change"
    assert verdicts["failed"] > 550


# --- writing ------------------------------------------------------------------------------------------------

RUN = "/v1/runs/chain"


def served(forge: Forge, parts: Parts, **changes: object) -> Served:
    """A hub that also tells about the run in ``parts``. ``changes`` are to its summary, or to what it says at some address."""
    manifest = dict(parts.members())["manifest.json"]
    forge.blobs[digest_bytes(manifest)] = manifest
    tasks = [{"id": task, "receipt": receipt, "state": "done"} for task, receipt in parts.index["nodes"].items()]
    answers = {
        f"{RUN}/nodes/0": {"total": len(tasks), "nodes": tasks[:1], "next": 1 if tasks[1:] else None},
        f"{RUN}/nodes/1": {"total": len(tasks), "nodes": tasks[1:], "next": None},
        **{address: answer for address, answer in changes.items() if "/" in address},
    }
    summary = {"state": "succeeded", "log_index": parts.index["run"], "manifest": digest_bytes(manifest)}
    summary |= {name: value for name, value in changes.items() if "/" not in name}  # type: ignore[misc]
    return Served(forge, {**answers, RUN: summary})


def archive_by_csci(members: Members) -> bytes:
    file = io.BytesIO()
    write_archive(file, members)
    return file.getvalue()


def test_archives_are_what_other_programs_would_have_written(path: Path, parts: Parts) -> None:
    for members in ([], parts.members()):
        assert archive_by_csci(members) == pack(path, members).read_bytes()


def test_archives_with_very_many_members(path: Path) -> None:
    """More than 65,535 need two additional records at the end."""
    members = [(f"entries/{number}.json", b"") for number in range(70_000)]
    assert archive_by_csci(members) == pack(path, members).read_bytes()
    with closing(Bundle(path)) as bundle:
        assert len(bundle.entry_indexes) == 70_000


def test_an_exported_bundle_can_be_verified(bench: Bench, tmp_path: Path, path: Path) -> None:
    forge = Forge()
    forge.run(factoring())
    parts = forge.run(chain(3))
    export_bundle(served(forge, parts), "chain", path, BlobStore(tmp_path / "scratch"))
    assert content_of(path) == sorted(parts.members())
    assert Bundle(path).entry_indexes == [3, 4, 5, 6]
    assert verify_bundle(path).verdict == "proven"
    again = path.with_name("again.zip")
    export_bundle(served(forge, parts), "chain", again, BlobStore(tmp_path / "scratch"))
    assert again.read_bytes() == path.read_bytes(), "the same log gives the same file"


@pytest.mark.parametrize(
    ("changes", "complaint"),
    [
        ({"state": "running"}, "run chain is running; only succeeded runs can be exported"),
        ({"state": "\x1b[2Jsucceeded"}, r"run chain is \[2Jsucceeded; only"),
        ({"state": None}, "do not make sense: state: "),
        ({"log_index": "0"}, "do not make sense: log_index: "),
        ({"manifest": "../../etc/passwd"}, "do not make sense: manifest: "),
        ({f"{RUN}/nodes/0": []}, "do not make sense"),
        ({f"{RUN}/nodes/0": {"nodes": [{"id": "t0", "receipt": None}], "next": None}}, "nodes.0.receipt"),
        ({f"{RUN}/nodes/0": {"nodes": [{"id": "\x1b[2J", "receipt": 1}], "next": None}}, "nodes.0.id"),
        ({f"{RUN}/nodes/0": {"nodes": [], "next": 0}}, "has no end"),
        ({f"{RUN}/nodes/0": {"nodes": [], "next": 10**9}}, "has no end"),
        ({f"{RUN}/nodes/0": {"nodes": [], "next": None}}, "does not match the tasks"),
        ({"/v1/log/entries/1": {"kind": "audit", "index": 1, "audited_at": 0}}, "task t0 is not a receipt"),
        ({"/v1/log/entries/1": b"[" * 10**5}, "do not make sense: invalid JSON"),
        ({"/v1/log/entries/1": {}}, "do not make sense"),
        ({"/v1/log/retracted": {"retracted": "none"}}, "do not make sense: retracted: "),
        ({"/v1/log/retracted": []}, "do not make sense"),
    ],
)
def test_a_hub_that_talks_nonsense(tmp_path: Path, path: Path, changes: dict[str, object], complaint: str) -> None:
    forge = Forge()
    hub = served(forge, forge.run(chain(2)), **changes)
    with pytest.raises(BundleError, match=complaint) as caught:
        export_bundle(hub, "chain", path, BlobStore(tmp_path / "scratch"))
    assert str(caught.value).isprintable()
    assert not path.exists()


def test_a_failed_export_leaves_nothing_behind(tmp_path: Path, path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    forge = Forge()
    hub = served(forge, forge.run(chain(1)))
    path.write_bytes(b"an older bundle")
    monkeypatch.setattr("csci.bundle.write_archive", lambda *_: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")))
    with pytest.raises(OSError, match="full"):
        export_bundle(hub, "chain", path, BlobStore(tmp_path / "scratch"))
    assert [file.name for file in tmp_path.iterdir() if file.is_file()] == [path.name]
    assert path.read_bytes() == b"an older bundle"
