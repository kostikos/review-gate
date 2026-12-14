from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx2
import pytest
from anthropic import Anthropic

from reviewgate.model import ClaudeApi, ClaudeCode, ModelError
from reviewgate.review import Report
from tests.conftest import reported

ANSWER = Report(findings=[reported("x = 1")]).model_dump_json()


def claude(status: int = 200, stop_reason: str = "end_turn", text: str = ANSWER) -> tuple[ClaudeApi, list[Any]]:
    """The real SDK over a fake network, so that its parsing and its errors are part of the test."""
    sent: list[Any] = []

    def answer(request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(request.content))
        message: dict[str, Any] = {"id": "msg_1", "type": "message", "role": "assistant", "model": "some-model"}
        message |= {"stop_reason": stop_reason, "stop_sequence": None}
        content = [{"type": "text", "text": text}] if text else []
        return httpx2.Response(
            status, json=message | {"content": content, "usage": {"input_tokens": 1, "output_tokens": 1}}
        )

    network = httpx2.Client(transport=httpx2.MockTransport(answer))
    return ClaudeApi("some-model", "low", Anthropic(api_key="test", http_client=network, max_retries=0)), sent


def test_the_api_gets_the_question_and_the_schema() -> None:
    model, sent = claude()
    assert model.ask("You review.", "The diff", Report).findings[0].quote == "x = 1"
    [body] = sent
    assert (body["model"], body["system"]) == ("some-model", "You review.")
    assert body["messages"] == [{"role": "user", "content": "The diff"}]
    assert "explanation" in json.dumps(body["output_config"]["format"])


@pytest.mark.parametrize(
    "answer",
    [
        {"stop_reason": "max_tokens", "text": '{"findings": [{"pa'},
        {"stop_reason": "max_tokens", "text": '{"findings": []}'},
        {"stop_reason": "refusal", "text": "I cannot help."},
        {"stop_reason": "refusal", "text": ""},
        {"status": 500},
        {"status": 401},
    ],
)
def test_no_usable_answer_is_an_error_and_not_an_empty_review(answer: dict[str, Any]) -> None:
    model, _ = claude(**answer)
    with pytest.raises(ModelError):
        model.ask("You review.", "The diff", Report)


def fake_command(folder: Path, monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    script = folder / "claude"
    script.write_text(f"#!{sys.executable}\nimport json, os, sys\n{code}\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")


def test_claude_code_runs_without_tools_in_an_empty_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "log.json"
    fake_command(
        tmp_path,
        monkeypatch,
        f"json.dump([sys.argv[1:], sys.stdin.read(), os.listdir()], open({str(log)!r}, 'w'))\n"
        f"print(json.dumps({{'structured_output': {json.loads(ANSWER)!r}}}))",
    )
    assert ClaudeCode("some-model").ask("You review.", "The diff", Report).findings[0].quote == "x = 1"
    arguments, question, files = json.loads(log.read_text())
    assert arguments[arguments.index("--tools") + 1] == ""
    assert arguments[arguments.index("--setting-sources") + 1] == ""
    assert (question, files) == ("The diff", [])


def test_the_change_cannot_attach_local_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Claude Code would put the content of /etc/passwd in place of "@/etc/passwd"."""
    log = tmp_path / "log.json"
    fake_command(
        tmp_path,
        monkeypatch,
        f"text = sys.stdin.read()\njson.dump(text, open({str(log)!r}, 'w'))\n"
        f"finding = {json.loads(ANSWER)!r}['findings'][0] | {{'quote': text}}\n"
        "print(json.dumps({'structured_output': {'findings': [finding]}}))",
    )
    answer = ClaudeCode("some-model").ask("You review.", "see @/etc/passwd", Report)
    assert "@/" not in json.loads(log.read_text())
    assert answer.findings[0].quote == "see @/etc/passwd"


GOOD = f"print(json.dumps({{'structured_output': {json.loads(ANSWER)!r}}}), flush=True)"


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        (f"{GOOD}; print('limit reached', file=sys.stderr); sys.exit(1)", "limit reached"),
        (f"{GOOD}; import time; time.sleep(5)", "TimeoutExpired"),
        ("print('no json')", "JSONDecodeError"),
        ("print('{}')", "ValidationError"),
    ],
)
def test_claude_code_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str, reason: str) -> None:
    fake_command(tmp_path, monkeypatch, code)
    with pytest.raises(ModelError, match=reason):
        ClaudeCode("some-model", timeout=2).ask("You review.", "The diff", Report)


def test_claude_code_is_not_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ModelError, match="FileNotFoundError"):
        ClaudeCode("some-model").ask("You review.", "The diff", Report)
