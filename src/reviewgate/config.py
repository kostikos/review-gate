from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from reviewgate.diff import read_file
from reviewgate.findings import Severity

CONFIG_FILE = ".review-gate.toml"


class ConfigError(ValueError):
    pass


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str = "claude-opus-5-5"
    effort: Literal["low", "medium", "high"] = "medium"
    block_at: Severity = "high"
    # What happens when the reviewers could not do their work, for example without an API key.
    on_incomplete: Literal["block", "warn"] = "block"
    ignore: list[str] = []
    max_batch_chars: Annotated[int, Field(ge=1_000)] = 60_000
    max_batches: Annotated[int, Field(ge=1)] = 4


def load(repo: Path, base: str) -> Config:
    """Read the settings of the base branch. A change must not loosen the rules it is judged by."""
    text = read_file(repo, base, CONFIG_FILE)
    try:
        return Config.model_validate(tomllib.loads(text or ""))
    except (tomllib.TOMLDecodeError, ValidationError) as exc:
        raise ConfigError(f"{CONFIG_FILE} of the base branch: {exc}") from exc
