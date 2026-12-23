from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from csci.hub.config import ConfigError, HubConfig
from csci.hub.core import Hub


def test_the_first_settings_file_says_what_the_defaults_are(tmp_path: Path) -> None:
    Hub.create(tmp_path / "hub", 'Folding "at" home \\ überall')
    file = tmp_path / "hub" / "hub.toml"
    assert HubConfig.load(file) == HubConfig(name='Folding "at" home \\ überall')
    shown = tomllib.loads(file.read_text(encoding="utf-8"))
    assert shown.keys() <= HubConfig.model_fields.keys()


def test_a_hub_behind_a_proxy(tmp_path: Path) -> None:
    Hub.create(tmp_path / "hub", "Behind Caddy", ["172.30.0.0/24", "::1"])
    assert HubConfig.load(tmp_path / "hub" / "hub.toml").trusted_proxies == ("172.30.0.0/24", "::1")


def test_impossible_settings_leave_nothing_behind(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"trusted_proxies: 'caddy' does not appear to be an IPv4 or IPv6 network"):
        Hub.create(tmp_path / "hub", "Behind Caddy", ["caddy"])
    assert not (tmp_path / "hub").exists()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("name = ", "Invalid value"),
        ("audit_rate = 2", "audit_rate: Input should be less than or equal to 1"),
        ("audit_rates = 0.1", "audit_rates: Extra inputs are not permitted"),
        ('trusted_proxies = ["10.0.0.1/8"]', "trusted_proxies: 10.0.0.1/8 has host bits set"),
    ],
)
def test_mistakes_are_explained(tmp_path: Path, text: str, message: str) -> None:
    file = tmp_path / "hub.toml"
    file.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        HubConfig.load(file)
    assert message in str(caught.value) and str(file) in str(caught.value)
    assert "pydantic" not in str(caught.value)


@pytest.mark.parametrize("text", ["", "\n \n"])
def test_an_empty_file_is_not_a_choice_of_defaults(tmp_path: Path, text: str) -> None:
    """A full disk can leave one behind. The hub would have accepted everybody, and believed its proxy to be one volunteer."""
    file = tmp_path / "hub.toml"
    file.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match="is empty; restore it from a backup"):
        HubConfig.load(file)


def test_a_large_server(tmp_path: Path) -> None:
    """No task can use more than 4 GiB. Whoever allowed 8 got a hub that said it was open, and stopped."""
    file = tmp_path / "hub.toml"
    file.write_text(f"referee_memory_bytes = {8 * 2**30}", encoding="utf-8")
    assert HubConfig.load(file).referee_memory_bytes == 4 * 2**30


def test_a_settings_file_in_another_encoding(tmp_path: Path) -> None:
    file = tmp_path / "hub.toml"
    file.write_bytes('name = "Universität"'.encode("latin-1"))
    with pytest.raises(ConfigError, match="is not UTF-8 text"):
        HubConfig.load(file)
