"""Hub settings, read from ``hub.toml`` in the hub's directory."""

from __future__ import annotations

import tomllib
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from csci.model import Line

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

    # --- leases ---
    lease_seconds: float = Field(default=60, gt=0)
    max_lease_seconds: float = Field(default=24 * 3600, gt=0)
    straggler_seconds: float = Field(default=600, gt=0)
    starvation_seconds: float = Field(default=60, ge=0)
    max_leases_per_worker: int = Field(default=64, ge=1)

    # --- referee: this machine re-runs suspicious work and every certificate checker ---
    referee_cores: int = Field(default=1, ge=1)
    referee_memory_bytes: int = Field(default=2 * GIB, ge=65536)
    referee_wall_seconds: float = Field(default=6 * 3600, gt=0)

    # --- resources ---
    min_free_bytes: int = Field(default=GIB, ge=0)
    max_kernel_bytes: int = Field(default=64 * 2**20, ge=1)
    max_blob_bytes: int = Field(default=GIB, ge=1)
    trusted_proxies: tuple[Annotated[str, Field(max_length=64)], ...] = ()

    @field_validator("trusted_proxies")
    @classmethod
    def _are_networks(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            ip_network(item)
        return value

    @property
    def proxy_networks(self) -> list[IPv4Network | IPv6Network]:
        return [ip_network(item) for item in self.trusted_proxies]

    @classmethod
    def load(cls, path: Path) -> Self:
        try:
            return cls.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            raise ConfigError(f"{path} does not exist; create a hub with `csci hub init`") from None
        except (tomllib.TOMLDecodeError, ValidationError) as exc:
            raise ConfigError(f"{path}: {exc}") from exc


TEMPLATE: Final = """\
# Settings of this csci hub. Restart `csci hub serve` after changing them.

# Shown to volunteers.
name = {name}

# "open": anybody may contribute. "approved": only volunteers you approved with `csci hub approve`.
registration = "open"

# How often accepted results are re-executed on this machine. Newcomers are always checked; the share falls towards
# audit_rate as a volunteer accumulates accepted results. A volunteer counts as established after `probation` of them.
audit_rate = 0.05
probation = 3

# What this machine may spend on re-execution and on certificate checkers. Tasks that need more memory than this are
# refused when a graph is submitted, because nobody here could ever check them.
referee_cores = 1
referee_memory_bytes = 2147483648

# Stop handing out work when the disk has less free space than this.
min_free_bytes = 1073741824

# If a reverse proxy sits in front of this hub, list its address here (for example ["127.0.0.1/32"] or a Docker
# network). Without it, every volunteer appears to come from the proxy's address.
trusted_proxies = []
"""
