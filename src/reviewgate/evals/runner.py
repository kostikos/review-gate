"""Measures two things: does it find planted mistakes, and does it stay quiet when there are none?"""

from __future__ import annotations

import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from importlib.resources import files as resources
from pathlib import Path

import yaml
from pydantic import BaseModel

from reviewgate import diff, gate, review
from reviewgate.config import Config
from reviewgate.model import Model

NEARBY = 3
PARALLEL = 4


class Case(BaseModel):
    id: str
    path: str
    before: str
    after: str
    # Text of the lines that a finding may point at. Empty means that the change is correct and must not be blocked.
    mistake: list[str] = []


@dataclass(frozen=True)
class Score:
    case: str
    passed: bool
    detail: str


def load() -> list[Case]:
    text = resources("reviewgate.evals").joinpath("cases.yaml").read_text(encoding="utf-8")
    return [Case.model_validate(item) for item in yaml.safe_load(text)]


def changed_files(case: Case) -> list[diff.FileDiff]:
    """Put the case into a real repository, so that the evals use the same path as a real change."""
    with tempfile.TemporaryDirectory() as folder:
        repo = Path(folder)
        target = repo / case.path
        target.parent.mkdir(parents=True, exist_ok=True)
        diff.git(repo, "init", "--quiet")
        for text in (case.before, case.after):
            target.write_text(text, encoding="utf-8")
            diff.git(repo, "add", "--all")
            identity = ["-c", "user.name=eval", "-c", "user.email=eval@example.com", "-c", "commit.gpgsign=false"]
            diff.git(repo, *identity, "commit", "--quiet", "--no-verify", "--allow-empty", "-m", "change")
        return diff.changes(repo, "HEAD~1", "HEAD")


def judge(case: Case, result: review.Review) -> Score:
    blocking = gate.decide(result, Config()).blocking
    seen = "; ".join(f"{f.severity} {f.path}:{f.line} {f.title}" for f in blocking) or "nothing blocking"
    if result.misplaced:
        seen += f" (ignored: {'; '.join(result.misplaced)})"
    if result.problems:
        return Score(case.id, False, "; ".join(result.problems))
    if not case.mistake:
        return Score(case.id, not blocking, seen)
    lines = enumerate(case.after.splitlines(), 1)
    places = [number for number, text in lines if any(part in text for part in case.mistake)]
    return Score(case.id, any(abs(f.line - place) <= NEARBY for f in blocking for place in places), seen)


def run(model: Model, only: str | None = None, repeat: int = 1) -> list[Score]:
    cases = [case for case in load() if only in (None, case.id)]
    with ThreadPoolExecutor(PARALLEL) as pool:
        return list(
            pool.map(lambda case: judge(case, review.run(changed_files(case), Config(), model)), cases * repeat)
        )


def table(scores: list[Score]) -> str:
    planted = {case.id for case in load() if case.mistake}
    lines = [f"{'ok  ' if score.passed else 'FAIL'} {score.case:<28} {score.detail}" for score in scores]
    for label, group in (
        ("mistakes found and blocked", [s for s in scores if s.case in planted]),
        ("correct changes let through", [s for s in scores if s.case not in planted]),
    ):
        lines.append(f"{label}: {sum(s.passed for s in group)}/{len(group)}")
    return "\n".join(lines)
