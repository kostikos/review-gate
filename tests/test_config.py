from __future__ import annotations

import pytest

from reviewgate.config import CONFIG_FILE, ConfigError, load
from tests.conftest import Repository


def test_a_change_cannot_loosen_its_own_rules(repository: Repository) -> None:
    base = repository.commit({CONFIG_FILE: 'block_at = "medium"\n'})
    repository.commit({CONFIG_FILE: 'block_at = "critical"\nignore = ["*"]\n'})
    settings = load(repository.path, base)
    assert (settings.block_at, settings.ignore) == ("medium", [])


def test_defaults_are_strict(repository: Repository) -> None:
    settings = load(repository.path, repository.commit({"a": "a"}))
    assert (settings.block_at, settings.on_incomplete) == ("high", "block")


@pytest.mark.parametrize("text", ["block_at = ", 'block_at = "never"', 'blok_at = "high"', "max_batches = 0"])
def test_mistakes_in_the_settings_are_errors(repository: Repository, text: str) -> None:
    base = repository.commit({CONFIG_FILE: text})
    with pytest.raises(ConfigError, match="base branch"):
        load(repository.path, base)
