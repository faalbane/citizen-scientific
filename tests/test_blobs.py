from __future__ import annotations

import os
from pathlib import Path

import pytest

from csci.blobs import BlobMismatch, BlobMissing, BlobStore, BlobTooLarge
from csci.canonical import digest_bytes


@pytest.fixture
def store(tmp_path: Path) -> BlobStore:
    return BlobStore(tmp_path / "blobs", durable=True)


def files_below(root: Path) -> list[Path]:
    return [path for path in root.rglob("*") if path.is_file()]


def test_round_trip(store: BlobStore) -> None:
    digest = store.put(b"hello")
    assert digest == digest_bytes(b"hello")
    assert store.put(b"hello") == digest
    assert digest in store
    assert (store.get(digest), store.size(digest), list(store)) == (b"hello", 5, [digest])
    store.delete(digest)
    store.delete(digest)
    assert digest not in store
    for action in (store.get, store.size):
        with pytest.raises(BlobMissing):
            action(digest)


def test_lies_leave_nothing_behind(store: BlobStore) -> None:
    with pytest.raises(BlobMismatch):
        store.put_stream([b"evil"], digest_bytes(b"good"), 100)
    with pytest.raises(BlobTooLarge):
        store.put_stream((b"x" * 10 for _ in range(10**9)), digest_bytes(b""), 1000)

    def broken():  # type: ignore[no-untyped-def]
        yield b"part"
        raise ConnectionError

    with pytest.raises(ConnectionError):
        store.put_stream(broken(), digest_bytes(b"part"), 100)
    assert files_below(store.root) == []


@pytest.mark.parametrize("digest", ["../../etc/passwd", "sha256:../../x", "", "sha256:" + "0" * 63])
def test_digests_cannot_be_paths(store: BlobStore, digest: str) -> None:
    for action in (store.path, store.get, store.delete, store.__contains__):
        with pytest.raises(ValueError, match="not a sha256 digest"):
            action(digest)


def test_corruption_is_detected_and_removed(store: BlobStore) -> None:
    digest = store.put(b"precious")
    store.path(digest).write_bytes(b"corrupted")
    with pytest.raises(BlobMismatch):
        store.get(digest)
    assert digest not in store


def test_trim_drops_least_recently_used(store: BlobStore) -> None:
    """Small files count as much as they take on the disk. 20,000 of them took 82 MiB where 10 were allowed."""
    digests = [store.put(bytes([n]) * 100) for n in range(5)]
    for age, digest in enumerate(digests):
        os.utime(store.path(digest), (1000 + age, 1000 + age))
    store.get(digests[0])  # touching a blob makes it recent
    assert store.trim(10_000, keep={digests[1]}) == 2 * 4096
    assert set(store) == {digests[0], digests[1], digests[4]}, "what has to stay does not count"


def test_a_file_that_windows_will_not_touch_while_it_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two tasks need the same input: one has it and reads it when the other one has finished downloading it."""
    store = BlobStore(tmp_path)

    def refuse(*_: object, **__: object) -> None:
        raise PermissionError(13, "The process cannot access the file because it is being used by another process")

    digest = store.put(b"shared input")
    monkeypatch.setattr(Path, "replace", refuse)
    store.put_stream([b"shared input"], digest, 100)
    assert store.get(digest) == b"shared input"
    with pytest.raises(PermissionError):
        store.put(b"something that is not there yet")
    monkeypatch.setattr(Path, "unlink", refuse)
    assert store.trim(0) == 0
