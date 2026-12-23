"""A hub that changes its story, and the volunteers who remember the old one."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from csci.checkpoint import Checkpoint, retracted_digest
from csci.client import HubRefused, HubUnreachable
from csci.evidence import EMPTY_VIEW
from csci.merkle import EMPTY_ROOT
from csci.worker.witness import LogTampered, Witness
from tests.evidence.forge import HUB, OTHER_HUB, Forge, Served, chain


def log_of(*words: object) -> Forge:
    """A log with one entry per word. What the entries mean does not matter to a witness."""
    forge = Forge()
    for word in words:
        forge.append({"word": word})
    return forge


def at_size(forge: Forge, size: int) -> Served:
    """The hub as it answered when its log had ``size`` entries."""
    return Served(log_of(*(entry["word"] for entry in forge.log[:size])))


def files(directory: Path) -> dict[str, bytes]:
    return {file.name: file.read_bytes() for file in directory.iterdir()}


# --- growing ------------------------------------------------------------------------------------------------


def test_an_honest_hub_is_believed_from_every_size_to_every_other(tmp_path: Path) -> None:
    whole = log_of(*range(13))
    hubs = [at_size(whole, size) for size in range(14)]
    for seen in range(14):
        for shown in range(seen, 14):
            witness = Witness(hubs[seen], tmp_path / f"{seen}-{shown}")
            assert witness.update() == whole.view(seen)
            witness._client = hubs[shown]
            assert witness.update() == witness.view == whole.view(shown)


def test_the_first_look(tmp_path: Path) -> None:
    witness = Witness(Served(log_of(1, 2)), tmp_path)
    assert witness.view == EMPTY_VIEW, "nothing is claimed before anything was seen"
    assert files(tmp_path) == {}
    witness.update()
    assert list(files(tmp_path).values()) == [log_of(1, 2).checkpoint().encode()]


def test_what_was_seen_is_remembered(tmp_path: Path) -> None:
    Witness(Served(log_of(1, 2, 3)), tmp_path).update()
    assert Witness(Served(log_of(1, 2, 3)), tmp_path).view == log_of(1, 2, 3).view()
    with pytest.raises(LogTampered):
        Witness(Served(log_of(1, 9, 3, 4)), tmp_path).update()


def test_a_delayed_answer_is_no_offence(tmp_path: Path) -> None:
    forge = log_of(*range(9))
    witness = Witness(Served(forge), tmp_path)
    witness.update()
    remembered = files(tmp_path)
    for size in range(9):
        witness._client = Served(forge, {"/v1/log/checkpoint": forge.checkpoint(size).encode()})
        assert witness.update() == forge.view(), "and does not make the witness forget"
    assert files(tmp_path) == remembered


# --- rewriting ----------------------------------------------------------------------------------------------


def test_every_rewritten_entry_is_noticed_by_everybody_who_saw_it(tmp_path: Path) -> None:
    honest = log_of(*range(8))
    for shown in range(1, 9):
        for victim in range(shown):
            words = [("x" if index == victim else index) for index in range(shown)]
            rewritten = Served(log_of(*words))
            for seen in range(1, shown + 1):
                witness = Witness(at_size(honest, seen), tmp_path / f"{shown}-{victim}-{seen}")
                witness.update()
                witness._client = rewritten
                if victim < seen:
                    with pytest.raises(LogTampered):
                        witness.update()
                    assert witness.view == honest.view(seen), "nobody signs for the new story"
                else:
                    assert witness.update() == log_of(*words).view(), "what comes later is the hub's to choose"


@pytest.mark.parametrize(
    "words",
    [(0, 1, 2), (0, 1), (), (3, 2, 1, 0), (0, 1, 2, 4), (0, 1, 2, 4, 5), (1, 2, 3, 4)],
    ids=["one lost", "two lost", "all lost", "reordered", "replaced", "replaced and continued", "beginning lost"],
)
def test_lost_and_replaced_entries(tmp_path: Path, words: tuple[int, ...]) -> None:
    """As after restoring an old backup. The hub can still open its log, but it cannot explain it."""
    witness = Witness(Served(log_of(0, 1, 2, 3)), tmp_path)
    witness.update()
    witness._client = Served(log_of(*words))
    if not words:
        assert witness.update().size == 4, "every log was empty once, so this could be a very old answer"
        return
    with pytest.raises(LogTampered, match=f"signed a log of 4 entries and now signs one of {len(words)}"):
        witness.update()


def test_two_lists_of_retractions_for_one_log(tmp_path: Path) -> None:
    forge = log_of(1, 2, 3)
    witness = Witness(Served(forge), tmp_path)
    witness.update()
    silent = forge.checkpoint(retracted=retracted_digest([1])).encode()
    witness._client = Served(forge, {"/v1/log/checkpoint": silent})
    with pytest.raises(LogTampered):
        witness.update()


@pytest.mark.parametrize(
    "answer",
    [
        HubRefused(400, "no"),
        {"proof": []},
        {"proof": ["AAAA"]},
        {"proof": ["\u00e9"]},
        {"proof": None},
        [],
        b"{",
        b"\xff",
    ],
)
def test_a_hub_that_offers_something_else_than_a_proof(tmp_path: Path, answer: object) -> None:
    witness = Witness(Served(log_of(1, 2)), tmp_path)
    witness.update()
    witness._client = Served(log_of(1, 2, 3), {"/v1/log/consistency": answer})
    with pytest.raises(LogTampered):
        witness.update()


# --- trouble that is no offence -------------------------------------------------------------------------------


@pytest.mark.parametrize("answer", [HubUnreachable("offline"), *(HubRefused(s, "sorry") for s in (429, 500, 503, 507))])
def test_a_hub_in_trouble_is_not_accused(tmp_path: Path, answer: Exception) -> None:
    witness = Witness(Served(log_of(1, 2)), tmp_path)
    witness.update()
    remembered = files(tmp_path)
    for address in ("/v1/log/consistency", "/v1/log/checkpoint"):
        witness._client = Served(log_of(1, 2, 3), {address: answer})
        with pytest.raises((HubUnreachable, HubRefused)):
            witness.update()
        assert (witness.view, files(tmp_path)) == (log_of(1, 2).view(), remembered)
    witness._client = Served(log_of(1, 2, 3))
    assert witness.update().size == 3


@pytest.mark.parametrize(
    "note",
    [
        Forge(OTHER_HUB).checkpoint(),
        Forge(OTHER_HUB).checkpoint(origin=HUB.id),
        Forge().checkpoint(origin=OTHER_HUB.id),
        Forge().checkpoint(root=bytes(32)),
        "",
        "\x1b[2J\n",
    ],
    ids=["another hub's", "signed by another hub", "about another log", "of an impossible log", "empty", "nonsense"],
)
def test_checkpoints_that_say_nothing_about_this_log(tmp_path: Path, note: str) -> None:
    for witness in (Witness(Served(log_of()), tmp_path / "new"), Witness(Served(log_of(1)), tmp_path / "old")):
        view = witness.update()
        witness._client = Served(log_of(1), {"/v1/log/checkpoint": note.encode()})
        with pytest.raises(HubUnreachable, match="the hub's checkpoint") as caught:
            witness.update()
        assert witness.view == view
        assert str(caught.value).isprintable()


# --- memory and evidence ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("damage", [b"", b"\xff\xfe\x00", b"garbage", Forge(OTHER_HUB).checkpoint().encode()])
def test_a_damaged_memory_starts_again(tmp_path: Path, damage: bytes) -> None:
    Witness(Served(log_of(1, 2)), tmp_path).update()
    (file,) = tmp_path.iterdir()
    file.write_bytes(damage)
    witness = Witness(Served(log_of(1, 2, 3)), tmp_path)
    assert witness.view == EMPTY_VIEW
    assert witness.update() == log_of(1, 2, 3).view()
    assert file.read_bytes() == log_of(1, 2, 3).checkpoint().encode()


def test_the_evidence_speaks_for_itself(tmp_path: Path) -> None:
    before, after = log_of(1, 2), log_of(1, 9, 3)
    witness = Witness(Served(before), tmp_path)
    witness.update()
    witness._client = Served(after)
    for _ in range(2):  # stopping and starting again changes nothing
        with pytest.raises(LogTampered, match="cannot prove that one continues the other") as caught:
            witness.update()
    evidence = sorted(file for file in tmp_path.iterdir() if ".conflict-" in file.name)
    assert len(evidence) == 2
    assert all(str(file) in str(caught.value) for file in evidence)
    statements = {Checkpoint.verify(file.read_bytes(), HUB.id) for file in evidence}
    assert statements == {
        Checkpoint(HUB.id, 2, before.tree.root()),
        Checkpoint(HUB.id, 3, after.tree.root()),
    }, "two notes that nobody but the hub can have signed"
    # The hub goes back to its first story, and the harness goes on. The evidence stays.
    before.append({"word": 3})
    witness._client = Served(before)
    assert witness.update().size == 3
    assert {Checkpoint.verify(file.read_bytes(), HUB.id) for file in evidence} == statements


def test_hubs_do_not_share_a_memory(tmp_path: Path) -> None:
    """Keys that begin alike can be searched for. Whoever has one must not get to overwrite what another hub signed."""
    hub, lookalike = Served(log_of(1, 2)), Served(log_of(7))
    lookalike._hub = HUB.id[:-4] + ("0000" if HUB.id[-4:] != "0000" else "1111")
    assert Witness(hub, tmp_path)._file != Witness(lookalike, tmp_path)._file


def test_many_tasks_at_once(tmp_path: Path) -> None:
    """A log that grows while several threads look at it is still one log."""
    forge = log_of(0)
    witness = Witness(Served(forge), tmp_path)
    problems: list[BaseException] = []

    def look() -> None:
        try:
            sizes = [witness.update().size for _ in range(25)]
            assert sizes == sorted(sizes)
        except BaseException as exc:
            problems.append(exc)

    threads = [threading.Thread(target=look) for _ in range(4)]
    for thread in threads:
        thread.start()
    while any(thread.is_alive() for thread in threads):
        forge.append({"word": len(forge.log)})
        time.sleep(0.001)
    assert not problems
    assert witness.update() == forge.view()


def test_nobody_overwrites_newer_knowledge(tmp_path: Path) -> None:
    """One task is still writing down what it saw while another one already hears of something newer."""
    writing, forge = threading.Event(), log_of(1, 2)

    class Slow(Witness):
        def _remember(self, note: bytes, checkpoint: Checkpoint) -> None:
            if checkpoint.size == 2:
                writing.set()
                time.sleep(0.2)
            super()._remember(note, checkpoint)

    witness = Slow(Served(forge), tmp_path)
    slow = threading.Thread(target=witness.update)
    slow.start()
    assert writing.wait(10)
    forge.append({"word": 3})
    witness.update()
    slow.join()
    assert witness.view.size == 3
    assert Witness(Served(forge), tmp_path).view.size == 3


def test_the_empty_log_has_one_root() -> None:
    assert EMPTY_VIEW.root == "sha256:" + EMPTY_ROOT.hex() == Forge().view().root
    assert Forge().run(chain(1)).index["run"] == 0
