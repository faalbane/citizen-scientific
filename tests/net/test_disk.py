"""The volunteer's limit holds for everything on the disk, whatever happens at the same time."""

from __future__ import annotations

import contextlib
import os
import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from csci.blobs import BlobMissing, BlobStore
from csci.canonical import digest_bytes
from csci.worker.disk import Shelf


@pytest.fixture(autouse=True)
def _every_byte_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("csci.blobs.BLOCK_BYTES", 1)


@pytest.fixture
def store(tmp_path: Path) -> BlobStore:
    return BlobStore(tmp_path / "blobs")


def sizes(*files: bytes) -> dict[str, int]:
    return {digest_bytes(data): len(data) for data in files}


def sending(store: BlobStore, data: bytes) -> Callable[[], None]:
    return lambda: store.put(data) and None


def never() -> None:
    pytest.fail("this file is here already")


def test_files_stay_until_the_last_task_has_let_go(store: BlobStore) -> None:
    shelf, data = Shelf(store, 160, 1), b"x" * 50
    digest = digest_bytes(data)
    assert shelf.reserve("a", sizes(data))
    shelf.fetch(digest, sending(store, data))
    assert shelf.reserve("b", sizes(data))
    shelf.fetch(digest, never)
    shelf.release("a")
    assert digest in store
    shelf.release("b")
    assert digest not in store, "it is larger than what is kept"


def test_a_file_that_several_tasks_need_counts_once(store: BlobStore) -> None:
    shelf, shared = Shelf(store, 200, 4), b"s" * 60
    for task in ("a", "b", "c"):
        assert shelf.reserve(task, sizes(shared))
    assert shelf.reserve("d", sizes(shared, b"x" * 40)), "60 and 40 are half of what there is"
    for task in ("a", "b", "c", "d"):
        shelf.release(task)
    assert shelf.reserve("e", sizes(b"y" * 100)), "and nothing is counted any more"


def test_small_files_count_as_much_as_the_disk_takes_for_them(
    store: BlobStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("csci.blobs.BLOCK_BYTES", 4096)
    files = [b"%d" % number for number in range(100)]
    shelf = Shelf(store, 2 * 100 * 4096, 1)
    assert shelf.reserve("a", sizes(*files, b""))
    assert not shelf.reserve("b", sizes(b"one more"), lambda: True)
    for data in files:
        store.put(data)
    shelf.release("a")
    assert len(list(store)) == 25, "an eighth"


def test_a_task_waits_until_there_is_room(store: BlobStore) -> None:
    shelf = Shelf(store, 200, 2)
    assert shelf.reserve("a", sizes(b"x" * 80))
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(shelf.reserve, "b", sizes(b"y" * 30))
        time.sleep(0.1)
        assert not waiting.done()
        shelf.release("a")
        assert waiting.result(10)


def test_first_come_first_served(store: BlobStore) -> None:
    """Otherwise small tasks would keep a large one from ever starting. Those that need no room do not have to wait."""
    shelf, order = Shelf(store, 200, 4), []

    def reserve(task: str, *files: bytes) -> None:
        assert shelf.reserve(task, sizes(*files))
        order.append(task)

    reserve("first", b"x" * 60)
    threads = []
    for task, data in (("large", b"y" * 90), ("small", b"z" * 10), ("the same file", b"x" * 60)):
        threads.append(threading.Thread(target=reserve, args=(task, data)))
        threads[-1].start()
        time.sleep(0.1)
    assert order == ["first", "the same file"]
    shelf.release("first")
    shelf.release("the same file")
    for thread in threads:
        thread.join(10)
    assert order[2:] == ["large", "small"]


def test_waiting_ends_when_the_task_is_cancelled(store: BlobStore) -> None:
    shelf, cancel = Shelf(store, 200, 2), threading.Event()
    assert shelf.reserve("a", sizes(b"x" * 80))
    with ThreadPoolExecutor(2) as pool:
        waiting = pool.submit(shelf.reserve, "b", sizes(b"y" * 30), cancel.is_set)
        time.sleep(0.05)
        behind = pool.submit(shelf.reserve, "c", sizes(b"z" * 20))
        time.sleep(0.05)
        cancel.set()
        assert waiting.result(10) is False
        assert behind.result(10) is True, "it is no longer in the way of those behind it"


def test_one_download_at_a_time_and_another_attempt_if_it_fails(store: BlobStore) -> None:
    shelf, data, attempts = Shelf(store, 1000, 4), b"data", []
    lock = threading.Lock()

    def unreliable() -> None:
        with lock:
            attempts.append(threading.current_thread().name)
            first = len(attempts) == 1
        time.sleep(0.05)
        if first:
            raise ConnectionError
        store.put(data)

    failures: list[str] = []

    def work(task: str) -> None:
        assert shelf.reserve(task, sizes(data))
        try:
            shelf.fetch(digest_bytes(data), unreliable)
        except ConnectionError:
            failures.append(task)

    threads = [threading.Thread(target=work, args=(f"t{number}",)) for number in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert (len(attempts), len(failures)) == (2, 1), "one failed, one succeeded, and two only waited"


def test_whoever_is_cancelled_does_not_wait_for_somebody_elses_download(store: BlobStore) -> None:
    shelf, begun, go_on = Shelf(store, 1000, 2), threading.Event(), threading.Event()

    def slow() -> None:
        begun.set()
        assert go_on.wait(10)
        store.put(b"data")

    thread = threading.Thread(target=shelf.fetch, args=(digest_bytes(b"data"), slow))
    thread.start()
    assert begun.wait(10)
    shelf.fetch(digest_bytes(b"data"), never, lambda: True)
    assert digest_bytes(b"data") not in store
    go_on.set()
    thread.join(10)
    assert digest_bytes(b"data") in store


def test_results_are_kept_if_they_are_small(store: BlobStore) -> None:
    shelf = Shelf(store, 1600, 2)
    shelf.keep([b"a" * 50, b"b" * 50])
    shelf.keep([b"c" * 50, b"d" * 51])
    assert set(store) == {digest_bytes(b"a" * 50), digest_bytes(b"b" * 50)}


def test_what_a_killed_harness_was_downloading_is_deleted(store: BlobStore) -> None:
    """Four crashes in the middle of downloads left 164 MiB, for a day. Nobody else uses this directory."""
    half = store.root / "incoming" / "half"
    half.write_bytes(b"half a file")
    os.utime(half, (time.time() + 100, time.time() + 100))  # somebody has set the clock back since
    Shelf(store, 1000, 1).tidy()
    assert list((store.root / "incoming").iterdir()) == []


@pytest.mark.parametrize("seed", range(5))
def test_the_limit_holds_at_every_moment(store: BlobStore, monkeypatch: pytest.MonkeyPatch, seed: int) -> None:
    """Many tasks with files and results of all sizes, some of them shared, on a disk that is watched all the time.

    Tasks used to reserve one file after the other. Then they blocked each other, gave up and fetched everything again.
    """
    limit, slots, rng = 8000, 6, random.Random(seed)
    files = [bytes([number]) * rng.choice((10, 300, 900, 1300)) for number in range(12)]  # any three fit into half
    shelf, most, lock, put = Shelf(store, limit, slots), 0, threading.Lock(), store.put

    def in_use() -> int:
        found = []
        for present in store:
            with contextlib.suppress(BlobMissing):  # just deleted
                found.append(store.size(present))
        return sum(found)

    def watched(data: bytes) -> str:
        nonlocal most
        with lock:
            digest = put(data)
            most = max(most, in_use())
        return digest

    monkeypatch.setattr(store, "put", watched)

    def work(slot: int) -> None:
        own = random.Random((seed + 1) * 100 + slot)
        for number in range(10):
            task, inputs = f"{slot}-{number}", own.sample(files, 3)
            assert shelf.reserve(task, sizes(*inputs))
            for data in inputs:
                shelf.fetch(digest_bytes(data), sending(store, data))
            time.sleep(own.random() / 500)
            assert all(digest_bytes(data) in store for data in inputs)
            shelf.keep([own.randbytes(own.choice((5, 80, 160, 400)))])
            shelf.release(task)

    with ThreadPoolExecutor(slots) as pool:
        list(pool.map(work, range(slots), timeout=60))
    assert limit // 3 < most <= limit * 3 // 4, "the rest is for compiled kernels"
    assert in_use() <= limit // 8
