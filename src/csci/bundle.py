"""One file with everything needed to check a finished computation, for example next to a paper.

A bundle is a zip archive with exactly these members:

* ``bundle.json``: which run this is and which log entry backs each task;
* ``manifest.json``: the computation as the scientist submitted it;
* ``checkpoint``: the hub's signed commitment to its whole log;
* ``leaves``: the hash of every log entry, which together must produce the checkpoint's root;
* ``entries/<index>.json``: the log entries this run relies on;
* ``blobs/<sha256>``: kernels, inputs and outputs.

Hubs serve all of this publicly, so anybody can make a bundle of any run; no cooperation from the operator is needed.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import Field

from csci.blobs import BlobStore
from csci.canonical import CanonicalError, digest_hex, parse_json
from csci.checkpoint import Checkpoint
from csci.client import HubClient
from csci.dag import plan
from csci.evidence import AcceptEntry, parse_log_entry
from csci.model import BlobRef, IdentityId, Manifest, Model, NodeId, OutputRef

MAX_BLOB_BYTES: Final = 2**30
MAX_JSON_BYTES: Final = 256 * 2**20
_MEMBER_RE: Final = re.compile(
    r"\A(?:bundle\.json|manifest\.json|checkpoint|leaves|entries/(?:0|[1-9][0-9]{0,14})\.json|blobs/[0-9a-f]{64})\Z"
)
_EPOCH: Final = (1980, 1, 1, 0, 0, 0)


class BundleError(Exception):
    """The file is not a well-formed bundle."""


class BundleIndex(Model):
    schema_: Literal["csci/bundle/v1"] = Field(default="csci/bundle/v1", alias="schema")
    hub: IdentityId
    run: int = Field(ge=0)  # log index of the run entry
    nodes: dict[NodeId, int]  # task -> log index of its receipt
    retracted: list[int]  # every retracted log index at the checkpoint's size


class Bundle:
    """Read access to a bundle, with nothing trusted beyond its shape."""

    def __init__(self, path: Path) -> None:
        try:
            self._zip = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile) as exc:
            raise BundleError(f"{path} is not a bundle: {exc}") from exc
        names = self._zip.namelist()
        strange = [name for name in names if _MEMBER_RE.match(name) is None]
        if strange:
            raise BundleError(f"unexpected file {strange[0][:100]!r} in the bundle")
        if len(set(names)) != len(names):
            # Two members with one name would let two readers see two different bundles.
            raise BundleError("the bundle contains the same file twice")
        missing = {"bundle.json", "manifest.json", "checkpoint", "leaves"} - set(names)
        if missing:
            raise BundleError(f"the bundle lacks {', '.join(sorted(missing))}")
        self._names = set(names)

    def close(self) -> None:
        self._zip.close()

    def read(self, name: str) -> bytes:
        try:
            with self._zip.open(name) as member:
                data = member.read(MAX_JSON_BYTES + 1)
        except (KeyError, zipfile.BadZipFile, NotImplementedError, RuntimeError) as exc:
            raise BundleError(f"cannot read {name} from the bundle: {exc}") from exc
        if len(data) > MAX_JSON_BYTES:
            raise BundleError(f"{name} is unreasonably large")
        return data

    def json(self, name: str) -> Any:
        try:
            return parse_json(self.read(name))
        except CanonicalError as exc:
            raise BundleError(f"{name}: {exc}") from exc

    @property
    def blob_digests(self) -> list[str]:
        return ["sha256:" + name.removeprefix("blobs/") for name in sorted(self._names) if name.startswith("blobs/")]

    @property
    def entry_indexes(self) -> list[int]:
        return sorted(int(name[8:-5]) for name in self._names if name.startswith("entries/"))

    def unpack_blobs(self, store: BlobStore) -> None:
        """Copy every blob into ``store``, which checks each against its name."""
        for digest in self.blob_digests:
            with self._zip.open("blobs/" + digest_hex(digest)) as member:
                store.put_stream(iter(lambda: member.read(1 << 20), b""), digest, MAX_BLOB_BYTES)


def export_bundle(
    client: HubClient, run: str, output: Path, scratch: BlobStore, on_progress: Callable[[str], None] = lambda _: None
) -> None:
    """Collect a finished run from its hub into the file ``output``."""
    summary = client.get_json(f"/v1/runs/{run}")
    if summary["state"] != "succeeded":
        raise BundleError(f"run {run} is {summary['state']}; only succeeded runs can be exported")
    receipts: dict[str, int] = {}
    offset: int | None = 0
    while offset is not None:
        page = client.get_json(f"/v1/runs/{run}/nodes/{offset}")
        receipts |= {node["id"]: node["receipt"] for node in page["nodes"]}
        offset = page["next"]

    on_progress("reading the hub's log")
    note = client.get("/v1/log/checkpoint").decode("utf-8")
    size = Checkpoint.verify(note, client.hub).size
    leaves = client.get(f"/v1/log/leaves/{size}")
    retracted = client.get_json(f"/v1/log/retracted/{size}")["retracted"]
    entries = {index: client.get(f"/v1/log/entries/{index}") for index in {summary["log_index"], *receipts.values()}}

    client.download(summary["manifest"], scratch, MAX_JSON_BYTES)
    manifest_bytes = scratch.get(summary["manifest"])
    manifest = Manifest.from_json(manifest_bytes)
    digests = _needed_blobs(manifest, {node: parse_log_entry(parse_json(entries[i])) for node, i in receipts.items()})
    for count, digest in enumerate(sorted(digests), 1):
        if digest not in scratch:
            on_progress(f"downloading file {count} of {len(digests)}")
            client.download(digest, scratch, MAX_BLOB_BYTES)

    index = BundleIndex(hub=client.hub, run=summary["log_index"], nodes=receipts, retracted=retracted)
    partial = output.with_name(output.name + ".partial")
    with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED) as archive:

        def add(name: str, data: bytes) -> None:
            info = zipfile.ZipInfo(name, _EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)

        add("bundle.json", index.to_canonical())
        add("manifest.json", manifest_bytes)
        add("checkpoint", note.encode("utf-8"))
        add("leaves", leaves)
        for number in sorted(entries):
            add(f"entries/{number}.json", entries[number])
        for digest in sorted(digests):
            add("blobs/" + digest_hex(digest), scratch.get(digest))
    partial.replace(output)


def _needed_blobs(manifest: Manifest, receipts: dict[str, Any]) -> set[str]:
    """Everything required to run any task or checker again, plus the final results."""
    graph = plan(manifest)
    needed = {info.digest for info in manifest.kernels.values()}

    def outcome(node: str) -> dict[str, str]:
        entry = receipts[node]
        if not isinstance(entry, AcceptEntry):
            raise BundleError(f"log entry for task {node!r} is not a receipt")
        return entry.outcome.outputs

    for node in manifest.nodes:
        for source in node.files.values():
            if isinstance(source, BlobRef):
                needed.add(source.blob)
            elif isinstance(source, OutputRef):
                needed.add(outcome(source.node)[source.output])
        if node.policy.mode == "certificate":
            needed |= set(outcome(node.id).values())
    for node_id in graph.sinks:
        needed |= set(outcome(node_id).values())
    return needed
