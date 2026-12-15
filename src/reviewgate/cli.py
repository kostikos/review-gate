"""Review a change and decide whether it may be merged."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import httpx

from reviewgate import config, diff, gate, review
from reviewgate.evals import runner
from reviewgate.github import PullRequest
from reviewgate.model import ClaudeApi, ClaudeCode, Model
from reviewgate.report import log_commands, summary

PASSED, BLOCKED, FAILED = 0, 1, 2


class UsageError(Exception):
    pass


def at_least_one(text: str) -> int:
    if (number := int(text)) < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def make_model(backend: str, name: str, effort: str) -> Model | None:
    if backend == "auto":
        backend = "api" if os.environ.get("ANTHROPIC_API_KEY") else "none"
    if backend == "api":
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise UsageError("--backend api needs the environment variable ANTHROPIC_API_KEY")
        return ClaudeApi(name, effort)
    return ClaudeCode(name, effort) if backend == "claude-code" else None


def check(arguments: argparse.Namespace) -> int:
    repo = Path(arguments.repo)
    settings = config.load(repo, diff.resolve(repo, arguments.base))
    head = diff.resolve(repo, arguments.head)
    files = diff.changes(repo, arguments.base, head, settings.ignore)
    model = make_model(arguments.backend, arguments.model or settings.model, settings.effort)
    result = review.run(files, settings, model)
    decision = gate.decide(result, settings)
    text = summary(result, decision)
    print(text)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print("\n".join(log_commands(result, decision)))
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(path).open("a", encoding="utf-8") as file:
            file.write(text + "\n")
    if arguments.pull_request:
        number, token = arguments.pull_request, os.environ["GITHUB_TOKEN"]
        pull = PullRequest.connect(arguments.repository, number, token, arguments.comment_author)
        try:
            print(f"\n{pull.publish(result, decision, head)} new comments on pull request {number}")
        except httpx.HTTPError as exc:  # the decision stands, whether or not somebody can read it there
            print(f"::warning title=review-gate::No comments on the pull request. {' '.join(str(exc).split())}")
    return PASSED if decision.may_merge else BLOCKED


def evaluate(arguments: argparse.Namespace) -> int:
    model = make_model(arguments.backend, arguments.model, "medium")
    if model is None:
        raise UsageError("the evals need a model: set ANTHROPIC_API_KEY or use --backend claude-code")
    if arguments.only and arguments.only not in {case.id for case in runner.load()}:
        raise UsageError(f"there is no case {arguments.only!r}")
    scores = runner.run(model, arguments.only, arguments.repeat)
    print(runner.table(scores))
    return PASSED if all(score.passed for score in scores) else BLOCKED


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="review-gate", description=__doc__)
    commands = root.add_subparsers(required=True)

    one = commands.add_parser("check", help="review the change between two revisions")
    one.add_argument("--repo", default=".")
    one.add_argument("--base", required=True, help="the branch to merge into; its settings apply")
    one.add_argument("--head", default="HEAD")
    one.add_argument("--backend", choices=["auto", "api", "claude-code", "none"], default="auto")
    one.add_argument("--model", help="instead of the model in the settings")
    one.add_argument("--pull-request", type=int, help="also comment there; needs GITHUB_TOKEN")
    one.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY"), help="owner/name")
    one.add_argument("--comment-author", default="github-actions[bot]", help="login of the app behind the token")
    one.set_defaults(run=check)

    two = commands.add_parser("eval", help="measure the reviewers on changes with known mistakes")
    two.add_argument("--backend", choices=["auto", "api", "claude-code"], default="auto")
    two.add_argument("--model", default="claude-opus-5-5")
    two.add_argument("--only", help="id of one case")
    two.add_argument("--repeat", type=at_least_one, default=1)
    two.set_defaults(run=evaluate)
    return root


def main() -> None:
    root = parser()
    arguments = root.parse_args()
    if getattr(arguments, "pull_request", None) and not (arguments.repository and os.environ.get("GITHUB_TOKEN")):
        root.error("--pull-request needs --repository and the environment variable GITHUB_TOKEN")
    try:
        sys.exit(arguments.run(arguments))
    except (diff.GitError, config.ConfigError, UsageError) as exc:
        print(f"review-gate: {exc}", file=sys.stderr)
    except Exception as exc:  # a crash is no verdict about the change: it must not read as "blocked"
        print(f"review-gate failed: {type(exc).__name__}: {exc}", file=sys.stderr)
    sys.exit(FAILED)
