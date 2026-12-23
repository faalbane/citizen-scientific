"""Who we are, and which hub we talk to."""

from __future__ import annotations

import argparse
import os
from collections.abc import Iterator
from contextlib import closing, contextmanager
from typing import Final

import httpx

from csci.cli.console import Console
from csci.cli.errors import CliError
from csci.client import HubClient, KnownHubs, known_hubs, normalise_url
from csci.identity import Identity, short_id
from csci.paths import config_dir, identity_file
from csci.protocol import HubInfo

HUB_VARIABLE: Final = "CSCI_HUB"


def add_hub_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--hub", metavar="URL", help=f"address of the hub (default: ${HUB_VARIABLE})")
    add_allow_http(parser)


def add_allow_http(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--allow-http",
        action="store_true",
        help="connect to a hub without encryption the first time, although somebody on the way could then pose as it",
    )


def own_identity(console: Console) -> Identity:
    """The user's key, created the first time it is needed."""
    file = identity_file()
    is_new = not file.exists()
    try:
        identity = Identity.load_or_create(file)
    except (ValueError, TypeError) as exc:
        raise CliError(
            f"{file} does not hold a usable key ({exc}). Restore it from a backup, or move it away to start with a new one."
        ) from exc
    if is_new:
        console.note(
            f"Created your key {short_id(identity.id)} in {file}. It is your record with every hub: back it up."
        )
    return identity


def pinned_hubs() -> KnownHubs:
    """The hub keys this computer trusts."""
    known = known_hubs(config_dir())
    try:
        known.get("")
    except ValueError as exc:
        raise CliError(
            f"{known.path} is damaged ({exc}). Delete it to trust hubs anew, after checking their keys with the operators."
        ) from exc
    return known


def hub_address(text: str | None, known: KnownHubs, *, allow_http: bool) -> str:
    """The address the user means, in the form under which its key is remembered."""
    text = text or os.environ.get(HUB_VARIABLE)
    if not text:
        raise CliError(f"no hub given. Name one, for example https://hub.example.org, or set {HUB_VARIABLE}.")
    try:
        url = normalise_url(text, allow_http=True)
        httpx.URL(url).host.encode("idna")
    except (ValueError, httpx.InvalidURL) as exc:
        raise CliError(f"{text!r} is not a hub address: {exc}") from exc
    if known.get(url) is None:
        # Encryption matters for the first contact only. From then on, the hub has to prove that it holds the known key.
        normalise_url(text, allow_http=allow_http)
    return url


@contextmanager
def connected(
    args: argparse.Namespace, console: Console, *, signed: bool = False
) -> Iterator[tuple[HubClient, HubInfo]]:
    """A client for the hub the user means, with the user's key if requests have to be ``signed``."""
    known = pinned_hubs()
    url = hub_address(args.hub, known, allow_http=args.allow_http)
    is_new = known.get(url) is None
    with closing(HubClient(url, known, own_identity(console) if signed else None)) as client:
        info = client.info()
        if is_new:
            console.note(
                f"First contact with {url}. From now on, only the holder of key {short_id(info.hub)} is trusted there."
            )
        yield client, info
