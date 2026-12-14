from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from reviewgate.diff import FileDiff, git, parse
from reviewgate.findings import Finding, Status
from reviewgate.model import ModelError
from reviewgate.review import Report, Reported, Verdict, Verdicts

# Put together here, so that no scanner mistakes this repository for one that leaks a token.
FAKE_TOKEN = "ghp" + "_" + "a1B2" * 9
KEY_BEGIN, KEY_END = ("-----" + word + " RSA PRIVATE KEY-----" for word in ("BEGIN", "END"))


class Repository:
    """A real git repository in a temporary folder."""

    def __init__(self, path: Path) -> None:
        self.path = path
        git(path, "init", "--quiet", "--initial-branch=main")
        for key, value in {"user.name": "test", "user.email": "test@example.com", "commit.gpgsign": "false"}.items():
            git(path, "config", key, value)

    def commit(self, files: dict[str, str | bytes | None]) -> str:
        for name, content in files.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                target.unlink()
            else:
                target.write_bytes(content.encode() if isinstance(content, str) else content)
        git(self.path, "add", "--all")
        git(self.path, "commit", "--quiet", "--no-verify", "--allow-empty", "-m", "change")
        return git(self.path, "rev-parse", "HEAD").strip()


@pytest.fixture
def repository(tmp_path: Path) -> Repository:
    return Repository(tmp_path)


def file(path: str = "app.py", *added: str) -> FileDiff:
    return parse(path, "\n".join([f"@@ -0,0 +1,{len(added)} @@", *(f"+{line}" for line in added)]))


def reported(quote: str, **changes: Any) -> Reported:
    values: dict[str, Any] = {"path": "app.py", "line": 1, "quote": quote, "severity": "high"}
    texts: dict[str, Any] = {
        "title": "It breaks",
        "explanation": "With an empty list.",
        "suggestion": "Check the length.",
    }
    return Reported(**(values | texts | changes))


def finding(**changes: Any) -> Finding:
    values: dict[str, Any] = {
        "path": "app.py",
        "line": 1,
        "severity": "high",
        "reviewer": "correctness",
        "title": "It breaks",
    }
    rest: dict[str, Any] = {"explanation": "With an empty list.", "quote": "x = items[0]", "status": Status.CONFIRMED}
    return Finding(**(values | rest | changes))


def verdict(number: int, word: str = "confirmed", **changes: Any) -> Verdict:
    values: dict[str, Any] = {
        "number": number,
        "verdict": word,
        "duplicate_of": None,
        "severity": "high",
        "reason": "Because.",
    }
    return Verdict(**(values | changes))


class Scripted:
    """Stands in for the model. Answers by reviewer name; "doubt" is the second opinion."""

    def __init__(self, **answers: list[Any] | Exception) -> None:
        self.answers = answers
        self.questions: dict[str, list[str]] = {}

    def ask[T: BaseModel](self, system: str, question: str, schema: type[T]) -> T:
        names = {"wrong behaviour only": "correctness", "security problems only": "security", "tests only": "tests"}
        name = next((name for text, name in names.items() if text in system), "doubt")
        self.questions.setdefault(name, []).append(question)
        answer = self.answers.get(name, [])
        if isinstance(answer, Exception):
            raise answer
        kind = {Report: "findings", Verdicts: "verdicts"}
        field = next(field for model, field in kind.items() if schema is model)
        return schema.model_validate({field: [item.model_dump() for item in answer]})


DOWN = ModelError("the API call failed")
