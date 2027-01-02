"""Hub settings, read from ``hub.toml`` in the hub's directory."""

from __future__ import annotations

import tomllib
from collections.abc import Sequence
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from csci.canonical import canonical_json
from csci.model import MAX_FUEL, MAX_MEMORY_BYTES, Line

GIB: Final = 2**30


class ConfigError(Exception):
    """hub.toml is unusable."""


class HubConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: Line = "A csci hub"
    registration: Literal["open", "approved"] = "open"

    # --- trust ---
    probation: int = Field(default=3, ge=0, le=1000)
    audit_rate: float = Field(default=0.05, ge=0, le=1)
    idle_audits: bool = True
    max_overruled_per_day: int = Field(default=10, ge=1)

    # --- leases ---
    lease_seconds: float = Field(default=60, gt=0)
    max_lease_seconds: float = Field(default=24 * 3600, gt=0)
    straggler_seconds: float = Field(default=600, gt=0)
    starvation_seconds: float = Field(default=60, ge=0)
    max_leases_per_worker: int = Field(default=64, ge=1)
    max_leases_per_newcomer: int = Field(default=2, ge=1)

    # --- referee: this machine re-runs suspicious work and every certificate checker ---
    referee_cores: int = Field(default=1, ge=1)
    referee_memory_bytes: int = Field(default=2 * GIB, ge=65536)
    referee_wall_seconds: float = Field(default=24 * 3600, gt=0)
    max_fuel: int = Field(default=10**13, ge=1, le=MAX_FUEL)

    # --- resources ---
    min_free_bytes: int = Field(default=GIB, ge=0)
    max_kernel_bytes: int = Field(
        default=64 * 2**20, ge=1, le=64 * 2**20
    )  # volunteers and verifiers refuse anything larger
    max_blob_bytes: int = Field(default=GIB, ge=1, le=GIB)
    trusted_proxies: tuple[Annotated[str, Field(max_length=64)], ...] = ()
    proxy_sends_files: bool = False

    @field_validator("trusted_proxies")
    @classmethod
    def _are_networks(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            ip_network(item)
        return value

    @field_validator("referee_memory_bytes")
    @classmethod
    def _no_more_than_a_task_can_use(cls, value: int) -> int:
        return min(value, MAX_MEMORY_BYTES)

    @property
    def proxy_networks(self) -> list[IPv4Network | IPv6Network]:
        return [ip_network(item) for item in self.trusted_proxies]

    @classmethod
    def load(cls, path: Path) -> Self:
        try:
            text = path.read_text(encoding="utf-8")
            if not text.strip():
                # A disk that was full, or a crash. That must not silently open an approved-only hub to everybody.
                raise ConfigError(f"{path} is empty; restore it from a backup")
            return cls._parse(text, str(path))
        except FileNotFoundError:
            raise ConfigError(f"{path} does not exist; create a hub with `csci hub init`") from None
        except UnicodeDecodeError as exc:
            raise ConfigError(f"{path} is not UTF-8 text") from exc

    @classmethod
    def _parse(cls, text: str, where: str) -> Self:
        try:
            return cls.model_validate(tomllib.loads(text))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{where}: {exc}") from exc
        except ValidationError as exc:
            problem = exc.errors(include_url=False, include_input=False)[0]
            setting = ".".join(str(part) for part in problem["loc"])
            raise ConfigError(f"{where}, {setting}: {str(problem['msg']).removeprefix('Value error, ')}") from exc

    @classmethod
    def first_file(
        cls,
        name: str,
        trusted_proxies: Sequence[str] = (),
        referee_memory_bytes: int = 2 * GIB,
        *,
        proxy_sends_files: bool = False,
    ) -> str:
        """The settings file of a new hub, with everything explained and otherwise set to its default."""
        # JSON strings, numbers and arrays of strings are written the same way in TOML.
        given = {
            "name": name,
            "trusted_proxies": list(trusted_proxies),
            "referee_memory_bytes": referee_memory_bytes,
            "proxy_sends_files": proxy_sends_files,
        }
        text = _TEMPLATE.format(**{key: canonical_json(value).decode("utf-8") for key, value in given.items()})
        cls._parse(text, "these settings are not possible")
        return text


_TEMPLATE: Final = """\
# Settings of this csci hub. Restart `csci hub serve` after changing them.

# Shown to volunteers.
name = {name}

# "open": anybody may contribute. "approved": only volunteers you approved with `csci hub approve`.
registration = "open"

# How often accepted results are re-executed on this machine. Newcomers are always checked; the share falls towards
# audit_rate as a volunteer accumulates accepted results. A volunteer counts as established after `probation` of them.
audit_rate = 0.05
probation = 3

# Spend idle time re-executing further results, at the lowest priority. The more of a computation is audited, the less
# room there is for a lie to survive in it. Turn off if this machine's processor time is metered.
idle_audits = true

# What this machine may spend on re-execution and on certificate checkers. Tasks beyond these limits are refused when a
# graph is submitted, because nobody here could ever check them. As a rule of thumb, one core keeps up with the audits of
# about 40 volunteer cores for tasks under a quorum of 2, and of about 20 for tasks under a certificate. While most volunteers
# are new, it is more like 4. If results stay unchecked for long, the dashboard shows it.
# Each core needs about 200 MiB more than referee_memory_bytes, which was chosen to fit this computer.
referee_cores = 1
referee_memory_bytes = {referee_memory_bytes}
max_fuel = 10000000000000

# Once this machine has overruled this many volunteers with accepted results in a day, it stops overruling such volunteers and
# asks you. Many "liars" at once are more likely a compiler bug on one kind of processor. Newcomers do not count, and
# everybody on one network counts as one, unless you approved them.
max_overruled_per_day = 10

# Stop accepting computations and handing out work when the disk has less free space than this.
min_free_bytes = 1073741824

# If a reverse proxy sits in front of this hub, list its address here (for example ["127.0.0.1/32"] or a Docker
# network). Without it, every volunteer appears to come from the proxy's address.
trusted_proxies = {trusted_proxies}

# Let that proxy send public files itself, which takes the load of large downloads off this hub. For every request the hub still
# decides whether the file is public, and then only says where it is. deploy/Caddyfile does its part. A proxy that does not
# would send empty files.
proxy_sends_files = {proxy_sends_files}
"""
