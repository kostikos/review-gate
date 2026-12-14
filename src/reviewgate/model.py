"""The language model behind one function: a question and a schema in, a checked answer out."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any, Protocol

from anthropic import Anthropic, APIError
from pydantic import BaseModel, ValidationError


class ModelError(RuntimeError):
    """No usable answer. The review is then incomplete, which is never the same as 'nothing found'."""


class Model(Protocol):
    def ask[T: BaseModel](self, system: str, question: str, schema: type[T]) -> T: ...


@dataclass
class ClaudeApi:
    model: str
    effort: Any = "medium"
    client: Anthropic = field(default_factory=lambda: Anthropic(timeout=300))

    def ask[T: BaseModel](self, system: str, question: str, schema: type[T]) -> T:
        try:
            response = self.client.messages.parse(
                model=self.model,
                max_tokens=16_000,
                system=system,
                thinking={"type": "adaptive"},
                output_config={"effort": self.effort},
                output_format=schema,
                messages=[{"role": "user", "content": question}],
            )
        except ValidationError as exc:  # cut off or refused answers do not fit the schema
            raise ModelError("the model gave no complete answer") from exc
        except APIError as exc:
            raise ModelError(f"the API call failed ({type(exc).__name__})") from exc
        if response.stop_reason != "end_turn" or response.parsed_output is None:
            raise ModelError(f"the model gave no complete answer ({response.stop_reason})")
        return response.parsed_output


@dataclass
class ClaudeCode:
    """Uses the Claude Code command line: for the pre-push hook and for evals on a machine without an API key."""

    model: str
    effort: str = "medium"
    timeout: int = 600

    def ask[T: BaseModel](self, system: str, question: str, schema: type[T]) -> T:
        command = ["claude", "-p", "--model", self.model, "--effort", self.effort, "--output-format", "json"]
        command += ["--json-schema", json.dumps(schema.model_json_schema()), "--system-prompt", system]
        # No tools, no settings, an empty folder: the text under review cannot make it read or run anything.
        command += ["--tools", "", "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence"]
        with tempfile.TemporaryDirectory() as folder:
            try:
                done = subprocess.run(
                    command,
                    input=question,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    cwd=folder,
                    check=True,
                )
                return schema.model_validate(json.loads(done.stdout).get("structured_output"))
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValidationError) as exc:
                raise ModelError(f"Claude Code gave no usable answer ({type(exc).__name__})") from exc
