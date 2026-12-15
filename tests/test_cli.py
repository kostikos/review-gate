from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from reviewgate import cli, review
from reviewgate.config import Config
from reviewgate.diff import git
from reviewgate.evals import runner
from reviewgate.github import PullRequest
from reviewgate.model import ClaudeApi, ClaudeCode
from tests.conftest import DOWN, FAKE_TOKEN, Repository, Scripted, reported, verdict


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ANTHROPIC_API_KEY", "GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GITHUB_TOKEN", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(name, raising=False)


def start(monkeypatch: pytest.MonkeyPatch, *arguments: str) -> int:
    monkeypatch.setattr(sys, "argv", ["review-gate", *arguments])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    return int(stopped.value.code or 0)


@pytest.fixture
def change(repository: Repository) -> list[str]:
    base = repository.commit({"app.py": "items = []\n", ".review-gate.toml": 'on_incomplete = "warn"\n'})
    repository.commit({"app.py": "items = []\nprint(items[0])\n"})
    return ["check", "--repo", str(repository.path), "--base", base]


def test_exit_codes(
    monkeypatch: pytest.MonkeyPatch, change: list[str], capsys: pytest.CaptureFixture[str], repository: Repository
) -> None:
    assert start(monkeypatch, *change) == 0
    assert "no API key" in capsys.readouterr().out
    model = Scripted(correctness=[reported("print(items[0])")], doubt=[verdict(1)])
    monkeypatch.setattr(cli, "make_model", lambda *_: model)
    assert start(monkeypatch, *change) == 1
    assert "please fix" in capsys.readouterr().out
    assert start(monkeypatch, "check", "--repo", str(repository.path), "--base", "missing") == 2


def test_a_leaked_token_blocks_and_is_not_printed(
    monkeypatch: pytest.MonkeyPatch, change: list[str], capsys: pytest.CaptureFixture[str], repository: Repository
) -> None:
    repository.commit({"deploy.sh": f"export TOKEN={FAKE_TOKEN}\n"})
    assert start(monkeypatch, *change, "--backend", "none") == 1
    assert FAKE_TOKEN not in capsys.readouterr().out


def test_a_change_cannot_switch_the_review_off(
    monkeypatch: pytest.MonkeyPatch, change: list[str], repository: Repository
) -> None:
    repository.commit({".review-gate.toml": 'ignore = ["*"]\n', "deploy.sh": f"export TOKEN={FAKE_TOKEN}\n"})
    assert start(monkeypatch, *change, "--backend", "none") == 1


def test_a_token_in_an_ignored_file_blocks(
    monkeypatch: pytest.MonkeyPatch, repository: Repository, capsys: pytest.CaptureFixture[str]
) -> None:
    base = repository.commit({".review-gate.toml": 'ignore = ["*.lock"]\non_incomplete = "warn"\n'})
    repository.commit({"deps/creds.lock": f"token = {FAKE_TOKEN}\n"})
    assert start(monkeypatch, "check", "--repo", str(repository.path), "--base", base, "--backend", "none") == 1
    assert "`deps/creds.lock`" in capsys.readouterr().out


def test_a_nul_byte_does_not_hide_a_token(
    monkeypatch: pytest.MonkeyPatch, change: list[str], repository: Repository
) -> None:
    repository.commit({"a.js": f"// \0\nconst t = '{FAKE_TOKEN}';\n".encode()})
    assert start(monkeypatch, *change, "--backend", "none") == 1


def test_output_for_github_actions(
    monkeypatch: pytest.MonkeyPatch, change: list[str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    page = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(page))
    start(monkeypatch, *change)
    assert "::warning title=Not reviewed::" in capsys.readouterr().out
    assert page.read_text(encoding="utf-8").startswith("## ")


def test_publishing(monkeypatch: pytest.MonkeyPatch, change: list[str], repository: Repository) -> None:
    published: list[Any] = []

    def publish(*values: Any) -> int:
        published.append(values)
        return 0

    monkeypatch.setattr(PullRequest, "publish", publish)
    target = ["--pull-request", "7", "--repository", "me/shop"]
    assert start(monkeypatch, *change, *target) == 2  # no token
    monkeypatch.setenv("GITHUB_TOKEN", "some-token")
    assert start(monkeypatch, *change, *target) == 0
    [(pull, _, _, head)] = published
    assert (pull.repository, pull.number) == ("me/shop", 7)
    assert head == git(repository.path, "rev-parse", "HEAD").strip()


def test_the_decision_stands_without_comments(
    monkeypatch: pytest.MonkeyPatch, change: list[str], capsys: pytest.CaptureFixture[str], repository: Repository
) -> None:
    """The token for a change from a fork may only read."""

    def refuse(*_: Any) -> int:
        raise httpx.HTTPError("403\nForbidden")

    monkeypatch.setattr(PullRequest, "publish", refuse)
    monkeypatch.setenv("GITHUB_TOKEN", "some-token")
    target = [*change, "--pull-request", "7", "--repository", "me/shop", "--backend", "none"]
    assert start(monkeypatch, *target) == 0
    assert "No comments on the pull request. 403 Forbidden" in capsys.readouterr().out
    repository.commit({"deploy.sh": f"export TOKEN={FAKE_TOKEN}\n"})
    assert start(monkeypatch, *target) == 1


def test_choice_of_the_model(monkeypatch: pytest.MonkeyPatch) -> None:
    assert cli.make_model("auto", "m", "low") is None
    assert isinstance(cli.make_model("claude-code", "m", "low"), ClaudeCode)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    assert isinstance(cli.make_model("auto", "m", "low"), ClaudeApi)
    assert isinstance(cli.make_model("api", "m", "low"), ClaudeApi)


def test_eval_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "make_model", lambda *_: Scripted())
    assert start(monkeypatch, "eval", "--only", "clean-docs", "--repeat", "2") == 0
    assert start(monkeypatch, "eval", "--only", "sql-injection") == 1
    assert "mistakes found and blocked: 0/1" in capsys.readouterr().out


def test_an_unknown_case_is_an_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    assert start(monkeypatch, "eval", "--backend", "claude-code", "--only", "typo") == 2
    assert "no case 'typo'" in capsys.readouterr().err


def test_evals_need_a_model(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    assert start(monkeypatch, "eval") == 2
    assert "set ANTHROPIC_API_KEY" in capsys.readouterr().err


@pytest.mark.parametrize("repeat", ["0", "-1"])
def test_evals_run_at_least_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], repeat: str
) -> None:
    monkeypatch.setattr(cli, "make_model", lambda *_: Scripted())
    assert start(monkeypatch, "eval", "--only", "clean-docs", "--repeat", repeat) == 2
    assert "must be at least 1" in capsys.readouterr().err


def test_the_api_without_a_key_fails(
    monkeypatch: pytest.MonkeyPatch, change: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert start(monkeypatch, *change, "--backend", "api") == 2
    assert "needs the environment variable ANTHROPIC_API_KEY" in capsys.readouterr().err


def test_a_crash_is_a_failure_not_a_block(
    monkeypatch: pytest.MonkeyPatch, change: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_: Any) -> None:
        raise TypeError("Could not resolve authentication method")

    monkeypatch.setattr(review, "run", broken)
    assert start(monkeypatch, *change) == 2
    assert "review-gate failed: TypeError: Could not resolve" in capsys.readouterr().err


@pytest.mark.parametrize("quote", ["$available = (int) $read->fetchColumn();", "$write->execute("])
def test_a_mistake_can_have_two_places(quote: str) -> None:
    case = next(case for case in runner.load() if case.id == "php-stock-race")
    model = Scripted(correctness=[reported(quote, path=case.path)], doubt=[verdict(1)])
    assert runner.judge(case, review.run(runner.changed_files(case), Config(), model)).passed


def test_a_false_alarm_fails_the_case() -> None:
    case = next(case for case in runner.load() if case.id == "clean-docs")
    alarm = reported("You need Docker 24 or newer.", path=case.path)
    files = runner.changed_files(case)
    blocked = review.run(files, Config(), Scripted(correctness=[alarm], doubt=[verdict(1)]))
    assert not runner.judge(case, blocked).passed
    assert runner.judge(case, review.run(files, Config(), Scripted())).passed
    assert not runner.judge(case, review.run(files, Config(), Scripted(security=DOWN))).passed


def test_cases_are_consistent() -> None:
    cases = runner.load()
    assert len({case.id for case in cases}) == len(cases)
    for case in cases:
        assert [case.after.count(part) for part in case.mistake] == [1] * len(case.mistake)
        assert [file.path for file in runner.changed_files(case)] == [case.path]


def test_scoring() -> None:
    case = next(case for case in runner.load() if case.id == "last-page-lost")
    files = runner.changed_files(case)
    quotes = ("if len(orders) < 100:", "def export(client):")
    right, elsewhere = (reported(quote, path=case.path) for quote in quotes)

    def score(model: Scripted) -> bool:
        return runner.judge(case, review.run(files, Config(), model)).passed

    assert score(Scripted(correctness=[right], doubt=[verdict(1)]))
    assert not score(Scripted(correctness=[elsewhere], doubt=[verdict(1)]))
    assert not score(Scripted())
