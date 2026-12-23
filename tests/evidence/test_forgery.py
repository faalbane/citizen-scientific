"""False results, dressed up by those who could want that: somebody with a file, a hub, or volunteers who do not exist."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from csci import quorum
from csci.canonical import canonical_json, digest_bytes
from csci.checkpoint import NONE_RETRACTED
from csci.evidence import EMPTY_VIEW, LogView, Vote
from csci.identity import Identity, is_identity
from csci.model import Outcome, Policy, Unit
from tests.evidence.conftest import Bench
from tests.evidence.forge import (
    ALICE,
    BOB,
    CAROL,
    HUB,
    MALLORY,
    OTHER_HUB,
    Forge,
    Parts,
    chain,
    factoring,
    pack,
    u32,
)

NOTHING = digest_bytes(b"nothing")


# --- somebody without keys edits an honest bundle ---------------------------------------------------------


def swap(table: dict[Any, Any], one: Any, other: Any) -> None:
    table[one], table[other] = table[other], table[one]


def drop_last_task(parts: Parts) -> None:
    parts.manifest["nodes"].pop()
    del parts.index["nodes"]["t2"]


def change_a_result(parts: Parts) -> None:
    forged = b"forged"
    receipt = parts.entries[3]
    receipt["outcome"]["outputs"]["stdout"] = digest_bytes(forged)
    parts.blobs[digest_bytes(forged)] = forged


EDITS: dict[str, tuple[Callable[[Parts], object], str]] = {
    "another title": (lambda p: p.manifest.update(title="Cold fusion"), "not the one that was submitted"),
    "another hub": (lambda p: p.index.update(hub=OTHER_HUB.id), "not from"),
    "a task dropped from the list": (lambda p: p.index["nodes"].pop("t2"), "exactly the tasks"),
    "a task added to the list": (lambda p: p.index["nodes"].update(t3=3), "exactly the tasks"),
    "a task dropped everywhere": (drop_last_task, "not the one that was submitted"),
    "a task renamed": (lambda p: p.manifest["nodes"][0].update(id="t9"), "not the one that was submitted"),
    "receipts swapped": (lambda p: swap(p.index["nodes"], "t1", "t2"), "different work"),
    "entries swapped": (lambda p: swap(p.entries, 1, 2), "entry 1 is not in the signed log"),
    "no receipt": (lambda p: p.entries.pop(2), "no receipt for task t1"),
    "a receipt that is a submission": (lambda p: p.index["nodes"].update(t1=0), "no receipt for task t1"),
    "a receipt before the beginning": (lambda p: p.index["nodes"].update(t1=-1), "no receipt for task t1"),
    "a submission that is a receipt": (lambda p: p.index.update(run=1), "no valid submission"),
    "a submission beyond the end": (lambda p: p.index.update(run=99), "no valid submission"),
    "another result": (change_a_result, "entry 3 is not in the signed log"),
    "a vote removed": (lambda p: p.entries[1]["votes"].pop(), "entry 1 is not in the signed log"),
    "an entry beyond the end": (lambda p: p.entries.update({4: p.entries[1]}), "entry 4 is not in the signed log"),
    "log hashes swapped": (lambda p: vars(p).update(leaves=p.leaves[32:] + p.leaves[:32]), "log hashes do not match"),
    "a log hash missing": (lambda p: vars(p).update(leaves=p.leaves[:-32]), "log hashes do not match"),
    "part of a log hash missing": (lambda p: vars(p).update(leaves=p.leaves[:-1]), "log hashes do not match"),
    "a retraction invented": (lambda p: p.index["retracted"].append(7), "retractions does not match"),
    "a file missing": (lambda p: p.blobs.pop(max(p.blobs)), "incomplete"),
    "a file added": (lambda p: p.blobs.update({digest_bytes(b"stray"): b"stray"}), "nothing to do with"),
    "one receipt for two tasks": (lambda p: p.index["nodes"].update(t2=2), "different work"),
}


@pytest.mark.parametrize("edit", EDITS)
def test_an_honest_bundle_edited_without_keys(bench: Bench, edit: str) -> None:
    parts = Forge().run(chain(3))
    change, complaint = EDITS[edit]
    change(parts)
    report = bench.verify(parts)
    assert (report.verdict, report.exit_code) == ("failed", 1)
    assert complaint in report.problems[0]


def test_no_file_can_be_changed_unnoticed(bench: Bench) -> None:
    parts = Forge().run(factoring())
    for digest, content in parts.blobs.items():
        changed = bench.verify(Parts(**{**vars(parts), "blobs": {**parts.blobs, digest: content + b"!"}}))
        assert changed.problems == [f"content does not match {digest}"]


def test_everything_belongs_to_the_computation(bench: Bench) -> None:
    """An entry can be in the log and still say nothing about this computation."""
    forge = Forge()
    forge.run(chain(1))
    parts = forge.run(factoring())
    parts.entries[0] = forge.log[0]
    assert "entries/0.json, which has nothing to do with this computation" in bench.verify(parts).problems[0]


# --- a hub that signs a false result ----------------------------------------------------------------------


def test_a_false_result_signed_by_invented_volunteers(bench: Bench) -> None:
    """The signatures are in order, so only recomputing helps, and nothing is claimed that would hide this."""
    parts = Forge().run(chain(4), lies={"t1": b"a breakthrough"})
    report = bench.verify(parts, replay=0)
    assert (report.verdict, report.exit_code) == ("consistent", 0)
    assert "nobody can tell from here who holds the signing keys" in report.summary()
    report = bench.verify(parts, replay=0, hub_key=None)
    assert (report.verdict, report.exit_code) == ("unproven", 2)
    report = bench.verify(parts, replay="all")
    assert (report.verdict, report.problems) == ("failed", ["re-executing task t1 gives a different result"])
    assert bench.verify(parts, hub_key=None).verdict == "failed", "small enough to be recomputed without being asked"


def test_a_false_result_that_only_the_hub_vouches_for(bench: Bench) -> None:
    parts = Forge().run(chain(1), lies={"t0": b"trust me"}, voters=())
    assert bench.verify(parts, replay=0).verdict == "unproven"
    assert bench.verify(parts, replay=1).problems == ["re-executing task t0 gives a different result"]


def test_a_wrong_certificate(bench: Bench) -> None:
    parts = Forge().run(factoring(91), lies={"factor": u32(12)})
    assert bench.verify(parts, replay=0).problems == ["the checker rejects the result of task factor"]


def test_a_valid_result_that_the_kernel_did_not_give(bench: Bench) -> None:
    """13 divides 91 as well, but the kernel looks for the smallest factor. A checker cannot see that."""
    parts = Forge().run(factoring(91), lies={"factor": u32(13)})
    report = bench.verify(parts)
    assert (report.verdict, report.levels["factor"]) == ("proven", "rechecked")
    assert "not that the task's own kernel produced it" in report.summary()
    assert bench.verify(parts, replay="all").problems == ["re-executing task factor gives a different result"]


@pytest.mark.parametrize("extra", [{"fuel": 5}, {"stderr": digest_bytes(b"")}, {"out/proof": NOTHING}])
def test_a_certificate_that_claims_more_than_the_checker_saw(bench: Bench, extra: dict[str, Any]) -> None:
    forge = Forge()
    forge.blobs[NOTHING] = b"nothing"

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        if policy.mode == "certificate":
            outputs = {**outcome.outputs, **{name: value for name, value in extra.items() if name != "fuel"}}
            outcome = Outcome.from_wire({**outcome.to_wire(), "fuel": extra.get("fuel", 0), "outputs": outputs})
        return forge.accept(unit, policy, outcome, [forge.vote(who, unit, policy, outcome) for who in (ALICE, BOB)])

    report = bench.verify(forge.run(factoring(), accept=accept))
    assert report.problems == ["the receipt for task factor claims more than its checker can certify"]


CHECKED: Policy = factoring().manifest().nodes[0].policy


@pytest.mark.parametrize("weaker", [quorum(1), quorum(3), CHECKED])
def test_a_receipt_under_another_policy(bench: Bench, weaker: Policy) -> None:
    forge = Forge()

    def accept(unit: Unit, _: Policy, outcome: Outcome) -> int:
        return forge.accept(unit, weaker, outcome, [forge.vote(ALICE, unit, weaker, outcome)])

    report = bench.verify(forge.run(chain(1), accept=accept))
    assert report.problems == ["task t0 was not verified the way the scientist asked for"]


def test_a_failure_passed_off_as_a_result(bench: Bench) -> None:
    forge = Forge()

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        failed = Outcome.from_wire({**outcome.to_wire(), "status": "failed", "exit_code": 3})
        return forge.accept(unit, policy, failed, [forge.vote(who, unit, policy, failed) for who in (ALICE, BOB)])

    assert bench.verify(forge.run(chain(1), accept=accept)).problems == ["task t0 did not succeed"]


def test_a_missing_intermediate_result(bench: Bench) -> None:
    forge = Forge()

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        less = Outcome.from_wire({**outcome.to_wire(), "outputs": {"stderr": digest_bytes(b"")}})
        return forge.accept(unit, policy, less, [forge.vote(who, unit, policy, less) for who in (ALICE, BOB)])

    assert "task 't0' did not produce 'stdout'" in bench.verify(forge.run(chain(2), accept=accept)).problems[0]


def with_submission(entry: dict[str, Any]) -> Parts:
    """An honest bundle, except that the log says this about where the computation came from."""
    honest, forge = Forge(), Forge()
    parts = honest.run(chain(1))
    forge.append(entry)
    forge.append(honest.log[1])
    parts.entries, parts.leaves, parts.checkpoint = dict(enumerate(forge.log)), forge.leaves(), forge.checkpoint()
    return parts


def submission_to(hub: Forge) -> dict[str, Any]:
    return hub.log[hub.submit(chain(1).manifest())]


@pytest.mark.parametrize(
    "entry",
    [
        {**submission_to(Forge()), "submitter": MALLORY.id},
        {**submission_to(Forge()), "signature": base64.b64encode(bytes(64)).decode()},
        {**submission_to(Forge()), "signature": "=" * 88},
        submission_to(Forge(OTHER_HUB)),
    ],
    ids=["in another name", "with an invalid signature", "without a signature", "to another hub"],
)
def test_a_submission_nobody_made(bench: Bench, entry: dict[str, Any]) -> None:
    report = bench.verify(with_submission(entry))
    assert report.problems == ["there is no valid submission for this computation in the log"]


def test_the_helper_changes_nothing_else(bench: Bench) -> None:
    assert bench.verify(with_submission(submission_to(Forge()))).verdict == "proven"


# --- votes --------------------------------------------------------------------------------------------------

Votes = Callable[[Forge, Unit, Policy, Outcome], Sequence[Vote]]


def with_votes(votes: Votes, dissent: Votes = lambda *_: []) -> Parts:
    """A bundle of one task with exactly these votes in its receipt."""
    forge = Forge()

    def accept(unit: Unit, policy: Policy, outcome: Outcome) -> int:
        return forge.accept(
            unit, policy, outcome, votes(forge, unit, policy, outcome), dissent(forge, unit, policy, outcome)
        )

    return forge.run(chain(1), accept=accept)


def bob_and(who: Identity, **changes: Any) -> Votes:
    return lambda forge, *about: [forge.vote(BOB, *about), forge.vote(who, *about, **changes)]


ODD_ROOT = "sha256:" + "0" * 64
FALSE_VOTES: dict[str, tuple[Votes, str]] = {
    "for another hub": (bob_and(ALICE, hub=OTHER_HUB.id), "is about something else"),
    "on another unit": (bob_and(ALICE, unit=NOTHING), "is about something else"),
    "under another policy": (bob_and(ALICE, policy=NOTHING), "is about something else"),
    "for another outcome": (bob_and(ALICE, outcome=NOTHING), "is for a different result"),
    "in somebody else's name": (bob_and(MALLORY, worker=ALICE.id), "is not valid"),
    "twice by one volunteer": (bob_and(BOB), "not from distinct volunteers"),
    "twice, in different words": (bob_and(BOB, log=EMPTY_VIEW), "not from distinct volunteers"),
    "by the hub itself": (bob_and(HUB), "not from distinct volunteers"),
    "with a view of another log": (bob_and(ALICE, log=LogView(size=1, root=ODD_ROOT)), "signed for a different log"),
    "with a view of another empty log": (bob_and(ALICE, log=LogView(size=0, root=ODD_ROOT)), "for a different log"),
    "with a view from the future": (bob_and(ALICE, log=LogView(size=2, root=ODD_ROOT)), "for a different log"),
    "with a view from the far future": (bob_and(ALICE, log=LogView(size=99, root=ODD_ROOT)), "for a different log"),
}


@pytest.mark.parametrize("kind", FALSE_VOTES)
def test_votes_that_prove_something_else(bench: Bench, kind: str) -> None:
    votes, complaint = FALSE_VOTES[kind]
    report = bench.verify(with_votes(votes))
    assert report.verdict == "failed"
    assert complaint in report.problems[0]


HONEST: Votes = lambda forge, *about: [forge.vote(who, *about) for who in (ALICE, BOB)]  # noqa: E731


@pytest.mark.parametrize(
    ("dissent", "complaint"),
    [
        ({"unit": NOTHING}, "is about something else"),
        ({"hub": OTHER_HUB.id}, "is about something else"),
        ({"outcome": NOTHING, "worker": BOB.id}, "is not valid"),
        ({"outcome": NOTHING, "log": LogView(size=1, root=ODD_ROOT)}, "signed for a different log"),
        ({}, "is listed as one against the result it is for"),
    ],
)
def test_invented_disagreement(bench: Bench, dissent: dict[str, Any], complaint: str) -> None:
    """Dissent counts for nothing, but a hub that makes it up is lying about something."""
    report = bench.verify(with_votes(HONEST, lambda forge, *about: [forge.vote(CAROL, *about, **dissent)]))
    assert complaint in report.problems[0]


def test_nobody_votes_for_and_against(bench: Bench) -> None:
    parts = with_votes(HONEST, lambda forge, *about: [forge.vote(ALICE, *about, outcome=NOTHING)])
    assert "not from distinct volunteers" in bench.verify(parts).problems[0]


def test_disagreement_is_mentioned(bench: Bench) -> None:
    parts = with_votes(HONEST, lambda forge, *about: [forge.vote(CAROL, *about, outcome=NOTHING)])
    report = bench.verify(parts, replay=0)
    assert (report.verdict, report.disputed) == ("consistent", 1)
    assert "A volunteer signed something else, and the hub overruled that." in report.summary()
    assert bench.verify(parts).disputed == 0, "recomputed at once, which settles it"


def test_a_hub_that_overruled_everybody(bench: Bench) -> None:
    """Nobody but the hub stands for this result, and two volunteers against it. That matters even more."""
    parts = with_votes(
        lambda *_: [], lambda forge, *about: [forge.vote(who, *about, outcome=NOTHING) for who in (ALICE, BOB)]
    )
    report = bench.verify(parts, replay=0)
    assert (report.verdict, report.count("hub_only"), report.disputed) == ("unproven", 1, 1)
    assert "A volunteer signed something else, and the hub overruled that." in report.summary()


# --- documents that say the same in other words, or leave something out -------------------------------------


def omissions(value: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """Every way to leave out one field, at any depth."""
    if isinstance(value, dict):
        for key in value:
            yield f"{path}.{key}", {name: item for name, item in value.items() if name != key}
        for key, item in value.items():
            yield from ((where, {**value, key: changed}) for where, changed in omissions(item, f"{path}.{key}"))
    if isinstance(value, list):
        for number, item in enumerate(value):
            for where, changed in omissions(item, f"{path}[{number}]"):
                yield where, [*value[:number], changed, *value[number + 1 :]]


@pytest.mark.parametrize("name", ["bundle.json", "manifest.json", "entries/0.json", "entries/1.json"])
def test_no_document_may_leave_anything_out(bench: Bench, tmp_path: Path, name: str) -> None:
    """Missing fields were filled in, so a bundle could hide which policy a task had and still be called proven."""
    members = Forge().run(factoring()).members()
    tried = 0
    for where, document in omissions(json.loads(dict(members)[name])):
        changed = [(item, canonical_json(document) if item == name else data) for item, data in members]
        assert bench.verify(pack(tmp_path / "x.zip", changed), replay=0).verdict == "failed", where
        tried += 1
    assert tried >= 5


@pytest.mark.parametrize("name", ["bundle.json", "manifest.json", "entries/0.json", "entries/1.json"])
def test_every_document_is_spelled_as_it_was_signed(bench: Bench, tmp_path: Path, name: str) -> None:
    members = Forge().run(chain(2)).members()
    honest = json.loads(dict(members)[name])
    for spelling in (
        json.dumps(honest),
        json.dumps(honest, indent=1),
        json.dumps(dict(reversed(honest.items())), separators=(",", ":")),
        canonical_json(honest).decode() + "\n",
        canonical_json(honest).decode().replace("sha256", "sha\\u0032" + "56", 1),
        canonical_json(honest).decode().replace(":0", ":-0", 1),
    ):
        if spelling.encode() == dict(members)[name]:
            continue  # nothing in this document can be spelled like that
        changed = [(item, spelling.encode() if item == name else data) for item, data in members]
        report = bench.verify(pack(tmp_path / "x.zip", changed))
        assert report.problems[0].startswith(f"{name} is malformed: "), spelling[:80]


BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def sloppy(signature: str) -> str:
    """The same bytes in another spelling: some bits of the last letter are not used."""
    letters = signature.rstrip("=")
    spelled = letters[:-1] + BASE64[BASE64.index(letters[-1]) + 1] + signature[len(letters) :]
    assert spelled != signature
    assert base64.b64decode(spelled) == base64.b64decode(signature)
    return spelled


def test_signatures_have_one_spelling(bench: Bench) -> None:
    """Others who check the log may read base64 more strictly. Then they would refuse what we accept."""

    def misspelled(forge: Forge, *about: Any) -> list[Vote]:
        votes = [forge.vote(who, *about) for who in (ALICE, BOB)]
        return [votes[0], votes[1].model_copy(update={"signature": sloppy(votes[1].signature)})]

    assert "a signature on task t0 is not valid" in bench.verify(with_votes(misspelled)).problems[0]


def test_nothing_unchecked_on_the_checkpoint(bench: Bench) -> None:
    parts = Forge().run(chain(1))
    text, _, signature = parts.checkpoint.partition("\n\n")
    name, _, blob = signature.rstrip("\n").rpartition(" ")
    stranger = "\u2014 reviewed-by-a-famous-university " + base64.b64encode(bytes(68)).decode()
    for lines in (f"{signature}{stranger}\n", f"{stranger}\n{signature}", signature + signature):
        assert "another signature" in bench.verify(replace(parts, checkpoint=f"{text}\n\n{lines}")).problems[0]
    odd = f"{text}\n\n{name} {sloppy(blob)}\n"
    assert "another signature" in bench.verify(replace(parts, checkpoint=odd)).problems[0]


@pytest.mark.parametrize("change", [lambda indexes: indexes[::-1], lambda indexes: indexes + indexes[-1:]])
def test_the_list_of_retractions_has_one_spelling(bench: Bench, change: Callable[[list[int]], list[int]]) -> None:
    """The digest that the hub signs is of the sorted list. What is in the bundle has to be that list, not a variant of it."""
    forge = Forge()
    old = forge.run(chain(3), lies={"t1": b"wrong", "t2": b"wrong"})
    for task in ("t1", "t2"):
        forge.retract(old.index["nodes"][task])
    parts = forge.run(chain(1))
    assert bench.verify(parts).verdict == "proven"
    parts.index["retracted"] = change(parts.index["retracted"])
    assert bench.verify(parts).problems == ["the list of retractions is not in order"]


@pytest.mark.parametrize("index", [-1, 4, 999])
def test_retractions_of_what_is_not_in_the_log(bench: Bench, index: int) -> None:
    forge = Forge()
    forge.run(chain(1))
    forge.retracted.append(index)
    assert bench.verify(forge.run(chain(1))).problems == ["the hub retracted something that is not in its log"]


def test_volunteers_may_know_different_parts_of_one_log(bench: Bench) -> None:
    forge = Forge()
    forge.run(chain(1))
    parts = forge.run(factoring(), accept=lambda *about: forge.accept(*about, _views(forge, *about)))
    assert bench.verify(parts, replay=0).verdict == "consistent"


def _views(forge: Forge, *about: Any) -> list[Vote]:
    sizes = {ALICE: 0, BOB: 1, CAROL: forge.tree.size}
    return [forge.vote(who, *about, log=forge.view(size)) for who, size in sizes.items()]


# --- keys that anybody can sign with ------------------------------------------------------------------------

# The point of order one, and its encoding with a superfluous sign bit. Under such a key, this signature fits any message.
WEAK_KEYS = ["01" + "00" * 31, "01" + "00" * 30 + "80"]
SIGNS_ANYTHING = base64.b64encode(bytes.fromhex("01" + "00" * 31) + bytes(32)).decode()


def test_the_weak_key_really_is_one() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(WEAK_KEYS[0]))
    for message in (b"this", b"that"):
        key.verify(base64.b64decode(SIGNS_ANYTHING), message)


@pytest.mark.parametrize("key", [*WEAK_KEYS, "00" * 32, "EC" + "ff" * 30 + "7f", "ec" + "ff" * 30 + "7f", "12", ""])
def test_unusable_keys(bench: Bench, key: str) -> None:
    assert not is_identity("ed25519:" + key)
    for where in ("worker", "submitter"):
        forge = Forge()
        parts = forge.run(chain(1))
        run, receipt = forge.log
        forged = Forge()
        if where == "submitter":
            forged.append({**run, "submitter": "ed25519:" + key, "signature": SIGNS_ANYTHING})
            forged.append(receipt)
        else:
            attestation = {**receipt["votes"][0]["attestation"], "worker": "ed25519:" + key}
            vote = {"attestation": attestation, "signature": SIGNS_ANYTHING}
            forged.append(run)
            forged.append({**receipt, "votes": [vote, receipt["votes"][1]]})
        parts.entries = dict(enumerate(forged.log))
        parts.leaves, parts.checkpoint = forged.leaves(), forged.checkpoint()
        report = bench.verify(parts)
        assert report.verdict == "failed"
        assert "not a usable ed25519 identity" in report.problems[0]


def test_a_key_that_is_no_key(bench: Bench) -> None:
    """Well-formed, but not a point on the curve. No signature is valid under it."""
    forge = Forge()
    parts = forge.run(chain(1))
    parts.index["hub"] = "ed25519:" + "02" + "00" * 31
    assert "no valid signature" in bench.verify(parts, hub_key=None).problems[0]


# --- histories ----------------------------------------------------------------------------------------------


def test_a_retracted_receipt_cannot_be_used(bench: Bench) -> None:
    forge = Forge()
    old = forge.run(chain(3), lies={"t1": b"wrong"})
    bad = old.index["nodes"]["t1"]
    forge.retract(bad)
    used = forge.parts(chain(3).manifest(), old.index["run"], old.index["nodes"])
    assert bench.verify(used).problems == ["the result of task t1 was retracted by the hub"]
    # Leaving it off the list does not help somebody who cannot sign another list.
    used.index["retracted"] = []
    assert bench.verify(used).problems == ["the list of retractions does not match the signed checkpoint"]
    # The hub can sign a false list. Its log refutes that, but nobody sees it here, and nothing is claimed about it.
    used.checkpoint = forge.checkpoint(retracted=NONE_RETRACTED)
    assert bench.verify(used, replay=0).verdict == "consistent"
    assert bench.verify(used).problems == ["re-executing task t1 gives a different result"]
    # The bundle from before the retraction still looks fine. That is what asking the hub is for.
    report = bench.verify(old, replay=0)
    assert (
        "Covers the first 4 entries of the hub's log. Use --online to look for later retractions." in report.summary()
    )


def test_a_stale_checkpoint(bench: Bench) -> None:
    forge = Forge()
    parts = forge.run(chain(3))
    parts.checkpoint = forge.checkpoint(2)
    assert bench.verify(parts).problems == ["the log hashes do not match the signed checkpoint"]
    parts.leaves = forge.leaves(2)
    assert bench.verify(parts).problems == ["entry 2 is not in the signed log"]


def test_checkpoints_for_something_else(bench: Bench) -> None:
    forge = Forge()
    parts = forge.run(chain(1))
    for note, complaint in [
        (forge.checkpoint(origin=OTHER_HUB.id), "belongs to another log"),
        (forge.checkpoint(root=bytes(32)), "log hashes do not match"),
        (forge.checkpoint(size=3), "log hashes do not match"),
        (Forge(OTHER_HUB).checkpoint(origin=HUB.id, size=2, root=forge.tree.root()), "no valid signature"),
        (forge.checkpoint().replace("\n2\n", "\n3\n"), "no valid signature"),
        ("", "no signature block"),
    ]:
        parts.checkpoint = note
        assert complaint in bench.verify(parts).problems[0]


def test_two_histories(bench: Bench) -> None:
    """Alice and Bob worked in a log that the hub does not want to show any more. Their votes give it away."""
    shown_to_volunteers, shown_to_the_world = Forge(), Forge()
    shown_to_volunteers.run(factoring())
    shown_to_the_world.run(chain(3))
    parts = shown_to_the_world.run(
        chain(4),
        accept=lambda *about: shown_to_the_world.accept(
            *about, [shown_to_volunteers.vote(who, *about) for who in (ALICE, BOB)]
        ),
    )
    report = bench.verify(parts)
    assert report.problems == [
        "a volunteer who worked on task t3 signed for a different log. The hub showed different histories to different "
        "people, or recorded a vote that it had to refuse"
    ]
