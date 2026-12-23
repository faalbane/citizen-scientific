"""The volunteer's limit holds for everything on the disk, whatever happens at the same time."""

from __future__ import annotations

import contextlib
import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from csci.blobs import BlobMissing, BlobStore
from csci.canonical import digest_bytes
from csci.worker.disk import Announce, NoRoom, Shelf


@pytest.fixture
def store(tmp_path: Path) -> BlobStore:
    return BlobStore(tmp_path / "blobs")


def sending(store: BlobStore, data: bytes, *, announced: bool = True) -> Callable[[Announce], None]:
    def download(announce: Announce) -> None:
        if announced:
            announce(len(data))
        store.put(data)

    return download


def never(_: Announce) -> None:
    pytest.fail("this file is here already")


def test_files_stay_until_the_last_task_has_let_go(store: BlobStore) -> None:
    shelf, data = Shelf(store, 160, 1), b"x" * 50
    digest = digest_bytes(data)
    assert shelf.obtain("a", digest, sending(store, data)) == 50
    assert shelf.obtain("b", digest, never) == 50
    shelf.release("a")
    assert digest in store
    shelf.release("b")
    assert digest not in store, "it is larger than what is kept"


def test_a_file_that_several_tasks_need_counts_once(store: BlobStore) -> None:
    shelf, shared = Shelf(store, 200, 4), b"s" * 60
    for task in ("a", "b", "c"):
        shelf.obtain(task, digest_bytes(shared), sending(store, shared))
    shelf.obtain("a", digest_bytes(b"x" * 40), sending(store, b"x" * 40))
    assert shelf.max_input_bytes == 60 + 40


def test_a_task_waits_until_there_is_room(store: BlobStore) -> None:
    shelf = Shelf(store, 200, 2)
    shelf.obtain("a", digest_bytes(b"x" * 80), sending(store, b"x" * 80))
    waiting = threading.Thread(target=shelf.obtain, args=("b", digest_bytes(b"y" * 30), sending(store, b"y" * 30)))
    waiting.start()
    time.sleep(0.1)
    assert waiting.is_alive()
    assert digest_bytes(b"y" * 30) not in store, "that it does not fit was clear before anything was stored"
    shelf.release("a")
    waiting.join(10)
    assert set(store) == {digest_bytes(b"y" * 30)}


def test_when_everybody_waits_for_everybody_one_gives_up(store: BlobStore) -> None:
    """Each of them holds what the other one needs. Without this rule, both would wait for ever."""
    shelf, begun, turned_away = Shelf(store, 200, 2), threading.Barrier(2), []

    def work(task: str) -> None:
        try:
            for size in (50, 40):
                data = task.encode() * size
                shelf.obtain(task, digest_bytes(data), sending(store, data))
                if size == 50:
                    begun.wait(10)
        except NoRoom:
            turned_away.append(task)
        finally:
            shelf.release(task)

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(work, "ab", timeout=20))
    assert len(turned_away) == 1


def test_waiting_ends_when_the_task_is_cancelled(store: BlobStore) -> None:
    shelf, cancel = Shelf(store, 200, 2), threading.Event()
    shelf.obtain("a", digest_bytes(b"x" * 80), sending(store, b"x" * 80))
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(shelf.obtain, "b", digest_bytes(b"y" * 30), sending(store, b"y" * 30), cancel.is_set)
        cancel.set()
        with pytest.raises(NoRoom):
            waiting.result(10)


def test_a_size_that_was_not_announced_counts_afterwards(store: BlobStore) -> None:
    shelf = Shelf(store, 100, 1)
    shelf.obtain("a", digest_bytes(b"x" * 30), sending(store, b"x" * 30, announced=False))
    with ThreadPoolExecutor(1) as pool:
        second = pool.submit(shelf.obtain, "b", digest_bytes(b"y" * 21), sending(store, b"y" * 21, announced=False))
        time.sleep(0.1)
        assert not second.done()
        shelf.release("a")
        assert second.result(10) == 21
    assert list(store) == [digest_bytes(b"y" * 21)]


def test_one_download_at_a_time_and_another_attempt_if_it_fails(store: BlobStore) -> None:
    shelf, data, attempts = Shelf(store, 1000, 4), b"data", []
    lock = threading.Lock()

    def unreliable(announce: Announce) -> None:
        with lock:
            attempts.append(threading.current_thread().name)
            first = len(attempts) == 1
        time.sleep(0.05)
        if first:
            raise ConnectionError
        sending(store, data)(announce)

    failures: list[str] = []

    def work(task: str) -> None:
        try:
            shelf.obtain(task, digest_bytes(data), unreliable)
        except ConnectionError:
            failures.append(task)

    threads = [threading.Thread(target=work, args=(f"t{number}",)) for number in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert (len(attempts), len(failures)) == (2, 1), "one failed, one succeeded, and two only waited"


def test_whoever_is_cancelled_does_not_wait(store: BlobStore) -> None:
    shelf, begun, go_on = Shelf(store, 1000, 2), threading.Event(), threading.Event()

    def slow(_: Announce) -> None:
        begun.set()
        assert go_on.wait(10)
        store.put(b"data")

    thread = threading.Thread(target=shelf.obtain, args=("a", digest_bytes(b"data"), slow))
    thread.start()
    assert begun.wait(10)

    def gives_up(_: Announce) -> None:
        raise InterruptedError

    with pytest.raises(InterruptedError):
        shelf.obtain("b", digest_bytes(b"data"), gives_up, lambda: True)
    go_on.set()
    thread.join(10)
    assert digest_bytes(b"data") in store


def test_results_are_kept_if_they_are_small(store: BlobStore) -> None:
    shelf = Shelf(store, 1600, 2)
    shelf.keep([b"a" * 50, b"b" * 50])
    shelf.keep([b"c" * 50, b"d" * 51])
    assert set(store) == {digest_bytes(b"a" * 50), digest_bytes(b"b" * 50)}


@pytest.mark.parametrize("seed", range(5))
def test_the_limit_holds_at_every_moment(store: BlobStore, monkeypatch: pytest.MonkeyPatch, seed: int) -> None:
    """Many tasks with files and results of all sizes, some of them shared, on a disk that is watched all the time.

    Those that are turned away try again, as they would after a round trip to the hub. In the end, everything is done.
    """
    limit, slots, rng = 8000, 6, random.Random(seed)
    files = [bytes([number]) * rng.choice((10, 300, 900, 1300)) for number in range(12)]  # any three fit into half
    shelf, most, lock, put = Shelf(store, limit, slots), 0, threading.Lock(), store.put

    def in_use() -> int:
        sizes = []
        for present in store:
            with contextlib.suppress(BlobMissing):  # just deleted
                sizes.append(store.size(present))
        return sum(sizes)

    def watched(data: bytes) -> str:
        nonlocal most
        with lock:
            digest = put(data)
            most = max(most, in_use())
        return digest

    monkeypatch.setattr(store, "put", watched)

    def attempt(task: str, inputs: list[bytes]) -> bool:
        try:
            for data in inputs:
                shelf.obtain(task, digest_bytes(data), sending(store, data))
            assert all(digest_bytes(data) in store for data in inputs)
            return True
        except NoRoom:
            return False

    def work(slot: int) -> None:
        own = random.Random((seed + 1) * 100 + slot)
        for number in range(30):
            task, inputs = f"{slot}-{number}", own.sample(files, 3)
            while not attempt(task, inputs):
                shelf.release(task)
            shelf.keep([own.randbytes(own.choice((5, 80, 160, 400)))])
            shelf.release(task)

    with ThreadPoolExecutor(slots) as pool:
        list(pool.map(work, range(slots), timeout=60))
    assert limit // 3 < most <= limit * 3 // 4, "the rest is for compiled kernels"
    assert in_use() <= limit // 8
