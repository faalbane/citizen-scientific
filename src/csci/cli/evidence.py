"""Commands for checking computations independently: ``export`` and ``verify``."""

from __future__ import annotations

import argparse
import json
import tempfile
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, Final

from csci.blobs import BlobStore
from csci.bundle import Bundle, BundleError, BundleIndex, export_bundle
from csci.cli.console import Console, Style
from csci.cli.errors import FINE, CliError
from csci.cli.outputs import OutputFile, left_over, save
from csci.cli.session import connected, hub_address, pinned_hubs
from csci.cli.values import format_size
from csci.client import HubClient, KnownHubs
from csci.identity import short_id
from csci.verify import Report, verify_bundle

_VERDICT_STYLE: Final[dict[str, Style]] = {"proven": "green", "failed": "red"}


# --- csci export ----------------------------------------------------------------------------------------


def export(args: argparse.Namespace, console: Console) -> int:
    output: Path = args.output or Path(f"{args.run}.zip")
    if not output.parent.is_dir():
        raise CliError(f"{output.parent} is not a directory.")
    if output.is_dir():
        raise CliError(f"{output} is a directory. Name the file to write.")
    with connected(args, console) as (client, _), tempfile.TemporaryDirectory(prefix="csci-export-") as scratch:
        export_bundle(client, args.run, output, BlobStore(Path(scratch)), console.progress)
    console.say(f"{output}  ({format_size(output.stat().st_size)})")
    console.say(f"Anybody can check it, without the hub: csci verify {output} --replay all")
    return FINE


# --- csci verify ----------------------------------------------------------------------------------------


def verify(args: argparse.Namespace, console: Console) -> int:
    path, target = args.bundle, args.extract
    if not path.is_file():
        raise CliError(f"{path} is not a file." if path.exists() else f"{path} does not exist.")
    if target is not None and target.exists() and not target.is_dir():
        raise CliError(f"{target} is not a directory.")
    key = args.hub_key or _remembered_key(path, console)
    replay = "auto" if args.replay is None else args.replay  # 0 means none
    with _online_hub(args.online) as online:
        report = verify_bundle(path, hub_key=key, replay=replay, online=online, on_progress=console.progress)
    if not args.json:
        _show_results(console, report)
    try:
        if target is not None and report.verdict != "failed":
            files = _final_files(report)
            for written in _extract(path, files, target):
                (console.note if args.json else console.say)(f"Wrote {written}")
            if files and (warning := left_over(target, files)):
                console.warn(warning)
    finally:  # a full disk is no reason to keep the verdict, which may have taken hours, to ourselves
        if args.json:
            console.json(_as_json(report))
        else:
            _show_verdict(console, report)
    return report.exit_code


def _remembered_key(path: Path, console: Console) -> str | None:
    """The key of the bundle's hub, if this computer has come to trust that hub at some address."""
    try:
        with closing(Bundle(path)) as bundle:
            hub = bundle.parse("bundle.json", BundleIndex.from_wire).hub
    except BundleError:
        return None  # the verification will say what is wrong with it
    pins = pinned_hubs().path
    known: dict[str, str] = json.loads(pins.read_text(encoding="utf-8")) if pins.exists() else {}
    for url, key in known.items():
        if key == hub:
            console.note(f"This computer knows the hub {short_id(hub)} from {url}, so its key is taken as confirmed.")
            return hub
    return None


@contextmanager
def _online_hub(address: str | None) -> Iterator[HubClient | None]:
    """A connection to the hub at ``address`` that takes nothing on trust.

    The bundle says which key the hub must have. So there is no first contact to protect, plain http does no harm, and the
    key that answers is not remembered for other commands.
    """
    if address is None:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="csci-online-") as scratch:
        known = KnownHubs(Path(scratch) / "known_hubs.json")
        with closing(HubClient(hub_address(address, known, allow_http=True), known)) as client:
            client.info()  # better to learn now than after hours of re-execution that nobody answers there
            yield client


def _show_results(console: Console, report: Report) -> None:
    if report.title:
        console.say(report.title, "bold")
    files = [result for result in report.results if result.size != 0 or result.name.startswith("out/")]
    if files:
        console.table(
            [
                f"{file.task}/{file.name}",
                "not in the bundle" if file.size is None else format_size(file.size),
                file.digest,
            ]
            for file in files
        )


def _show_verdict(console: Console, report: Report) -> None:
    if report.verdict != "failed":
        for problem in report.problems:
            console.warn(problem)
    verdict, *details = report.summary().splitlines()
    console.explain(verdict, _VERDICT_STYLE.get(report.verdict, "yellow"))
    for line in details:
        console.explain(line)


def _final_files(report: Report) -> list[OutputFile]:
    files = (
        OutputFile(file.task, file.name, file.digest, file.size) for file in report.results if file.size is not None
    )
    return [file for file in files if not file.is_noise]


def _extract(path: Path, files: list[OutputFile], directory: Path) -> list[Path]:
    """Write the final outputs. Their digests are the ones that were just verified, even if the file has changed since."""
    with tempfile.TemporaryDirectory(prefix="csci-extract-") as scratch, closing(Bundle(path)) as bundle:
        store = BlobStore(Path(scratch))
        bundle.unpack_blobs(store)
        return save(store, files, directory)


def _as_json(report: Report) -> dict[str, Any]:
    return {**asdict(report), "exit_code": report.exit_code, "summary": report.summary()}
