"""``csci export`` and ``csci verify``."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from csci.cli import evidence
from csci.demo import forge
from csci.identity import Identity, short_id
from tests.cli.conftest import Cli, RealHub
from tests.hub.world import World, simple_graph


@pytest.fixture
def bundle(finished: RealHub, cli: Cli, tmp_path: Path, home: Path) -> Path:
    """A bundle of a real computation, in the hands of somebody who has never heard of its hub."""
    path = tmp_path / "greeting.zip"
    assert cli("export", finished.run, "--hub", finished.url, "-o", path).status == 0
    (home / "known_hubs.json").unlink()
    return path


def test_exporting(finished: RealHub, cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = cli("export", finished.run, "--hub", finished.url)
    assert result.status == 0
    assert (tmp_path / f"{finished.run}.zip").is_file()
    assert f"csci verify {finished.run}.zip --replay all" in result.out
    missing = cli("export", finished.run, "--hub", finished.url, "-o", tmp_path / "nowhere" / "x.zip")
    assert (missing.status, missing.err) == (2, f"csci: {tmp_path / 'nowhere'} is not a directory.\n")
    assert "is a directory. Name the file" in cli("export", finished.run, "--hub", finished.url, "-o", tmp_path).err


def test_only_finished_runs_can_be_exported(cli: Cli, world: World, tmp_path: Path) -> None:
    run = world.submit(simple_graph())
    result = cli("export", run, "-o", tmp_path / "x.zip")
    assert result.status == 2
    assert "only succeeded runs can be exported" in result.err
    assert not (tmp_path / "x.zip").exists()


def test_everything_can_be_proven_here(cli: Cli, bundle: Path) -> None:
    result = cli("verify", bundle, "--replay", "all")
    assert result.status == 0
    lines = result.out.splitlines()
    assert lines[0] == "Saying ok, twice over"
    assert lines[1].startswith("claim/stdout  2 bytes  sha256:")
    assert lines[2].startswith("total/stdout  2 bytes  sha256:")
    assert lines[3].startswith("PROVEN HERE."), "the results come first and the verdict last"
    assert "stderr" not in result.out


def test_what_rests_on_trust_is_said_to(finished: RealHub, cli: Cli, bundle: Path) -> None:
    unknown = cli("verify", bundle, "--replay", "0")
    assert unknown.status == 2
    assert "pass --hub-key" in unknown.out
    known = cli("verify", bundle, "--replay", "0", "--hub-key", finished.hub.id)
    assert known.status == 0
    assert "PROVEN" not in known.out
    assert "signatures: 3 results" in known.out


def test_a_known_hub_needs_no_key(finished: RealHub, cli: Cli, bundle: Path) -> None:
    cli("status", "--hub", finished.url)
    result = cli("verify", bundle, "--replay", "0")
    assert result.status == 0
    assert f"knows the hub {short_id(finished.hub.id)} from {finished.url}" in result.err


def test_knowing_another_hub_says_nothing_about_this_one(cli: Cli, bundle: Path, home: Path) -> None:
    """Anybody can make a hub, volunteers and a bundle. It must not count as known because some hub is."""
    stranger = Identity.from_seed(b"h" * 32).id
    (home / "known_hubs.json").write_text(json.dumps({"https://hub.example.org": stranger}), encoding="utf-8")
    result = cli("verify", bundle, "--replay", "0")
    assert result.status == 2
    assert "taken as confirmed" not in result.err
    assert "pass --hub-key" in result.out


def test_the_hub_can_be_asked_for_news(finished: RealHub, cli: Cli, bundle: Path, home: Path) -> None:
    result = cli("verify", bundle, "--replay", "all", "--online", finished.url)
    assert result.status == 0
    assert "Use --online" not in result.out
    assert not (home / "known_hubs.json").exists(), "verifying a file does not make anybody trust its hub"


def test_another_hub_cannot_speak_for_the_one_in_the_bundle(cli: Cli, world: World, bundle: Path) -> None:
    result = cli("verify", bundle, "--replay", "0", "--online", os.environ["CSCI_HUB"])
    assert result.status == 1
    assert "FAILED" in result.out


def test_an_unreachable_hub_is_no_verdict(cli: Cli, bundle: Path) -> None:
    result = cli("verify", bundle, "--online", "http://127.0.0.1:1")
    assert result.status == 2
    assert "cannot reach" in result.err
    assert result.out == "", "and it is noticed before any work is done"


def test_the_wrong_key(cli: Cli, bundle: Path) -> None:
    result = cli("verify", bundle, "--hub-key", Identity.from_seed(b"o" * 32).id)
    assert result.status == 1
    assert "FAILED" in result.out


@pytest.mark.parametrize(
    ("old", "new"), [(b"Saying ok, twice over", b"Saying ok, a million times"), (b"ok", b"no")], ids=["title", "result"]
)
def test_a_forged_bundle_fails_and_nothing_is_extracted(
    cli: Cli, bundle: Path, tmp_path: Path, old: bytes, new: bytes
) -> None:
    forge(bundle, tmp_path / "forged.zip", old, new)
    result = cli("verify", tmp_path / "forged.zip", "--replay", "all", "--extract", tmp_path / "out")
    assert result.status == 1
    assert result.out.splitlines()[-1].startswith("FAILED: ")
    assert not (tmp_path / "out").exists()


def test_extracting_the_results(cli: Cli, bundle: Path, tmp_path: Path) -> None:
    result = cli("verify", bundle, "--replay", "1", "--extract", tmp_path / "out")
    assert result.status == 2, "nobody has confirmed the hub's key"
    files = [path.relative_to(tmp_path / "out") for path in (tmp_path / "out").rglob("*") if path.is_file()]
    assert sorted(path.as_posix() for path in files) == ["claim/stdout", "total/stdout"]
    assert (tmp_path / "out" / "total" / "stdout").read_bytes() == b"ok"
    assert result.out.index("Wrote ") < result.out.index("NOT ESTABLISHED")


def test_results_of_another_computation_next_to_the_extracted_ones(cli: Cli, bundle: Path, tmp_path: Path) -> None:
    (tmp_path / "out" / "chunk-7").mkdir(parents=True)
    (tmp_path / "out" / "chunk-7" / "stdout").write_text("from another bundle")
    result = cli("verify", bundle, "--replay", "all", "--extract", tmp_path / "out")
    assert f"Warning: {tmp_path / 'out'} still holds results of an earlier computation: chunk-7." in result.err


def test_the_verdict_is_given_even_if_the_results_cannot_be_written(
    cli: Cli, bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: object) -> None:
        raise OSError(28, "No space left on device", "x")

    monkeypatch.setattr(evidence, "save", full)
    result = cli("verify", bundle, "--replay", "all", "--extract", tmp_path / "out")
    assert result.status == 2
    assert "PROVEN HERE." in result.out
    assert "x: No space left on device" in result.err


def test_an_impossible_target_is_noticed_before_anything_is_verified(cli: Cli, bundle: Path) -> None:
    result = cli("verify", bundle, "--extract", bundle)
    assert (result.status, result.out, result.err) == (2, "", f"csci: {bundle} is not a directory.\n")
    directory = cli("verify", bundle.parent)
    assert (directory.status, directory.err) == (2, f"csci: {bundle.parent} is not a file.\n")


def test_a_report_for_programs(cli: Cli, bundle: Path, tmp_path: Path) -> None:
    result = cli("verify", bundle, "--replay", "all", "--json", "--extract", tmp_path / "out")
    document = json.loads(result.out)
    assert document["verdict"] == "proven"
    assert document["exit_code"] == result.status == 0
    assert document["levels"].keys() == {"part-0", "part-1", "total", "claim"}
    assert set(document["levels"].values()) <= {"recomputed", "rechecked"}
    assert {file["task"] for file in document["results"]} == {"total", "claim"}
    assert document["summary"].startswith("PROVEN HERE.")
    assert "Wrote " in result.err


def test_files_that_are_no_bundles(cli: Cli, tmp_path: Path) -> None:
    missing = cli("verify", tmp_path / "missing.zip")
    assert (missing.status, missing.err) == (2, f"csci: {tmp_path / 'missing.zip'} does not exist.\n")
    (tmp_path / "garbage.zip").write_bytes(b"garbage")
    garbage = cli("verify", tmp_path / "garbage.zip")
    assert garbage.status == 1
    assert "FAILED" in garbage.out
    assert "not a bundle" in garbage.out
