from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from reviewgate.config import Config
from reviewgate.diff import FileDiff
from reviewgate.findings import Status
from reviewgate.gate import Outcome, decide
from reviewgate.review import Review, batches, place, run
from tests.conftest import DOWN, FAKE_TOKEN, Scripted, file, finding, reported, verdict

CONFIG = Config()
CODE = file("app.py", "def first(items):", "    return items[0]", "", "def last(items):", "    return items[0]")
PROBLEM = reported("return items[0]", line=2)


def test_confirmed_findings_block() -> None:
    model = Scripted(correctness=[PROBLEM], doubt=[verdict(1)])
    review = run([CODE], CONFIG, model)
    assert [(f.line, f.reviewer, f.status) for f in review.findings] == [(2, "correctness", Status.CONFIRMED)]
    assert decide(review, CONFIG).outcome == Outcome.BLOCKED


def test_refuted_findings_do_not_count_but_stay_visible() -> None:
    model = Scripted(correctness=[PROBLEM], doubt=[verdict(1, "refuted", reason="Never empty.")])
    review = run([CODE], CONFIG, model)
    assert review.findings == []
    assert review.refuted[0][1] == "Never empty."
    assert decide(review, CONFIG).outcome == Outcome.PASSED


def test_the_second_opinion_sets_the_severity() -> None:
    model = Scripted(correctness=[PROBLEM], doubt=[verdict(1, severity="low")])
    review = run([CODE], CONFIG, model)
    assert review.findings[0].severity == "low"
    assert decide(review, CONFIG).may_merge


@pytest.mark.parametrize("answer", [DOWN, []])
def test_without_a_second_opinion_the_finding_still_blocks(answer: Exception | list[Any]) -> None:
    model = Scripted(correctness=[PROBLEM], doubt=answer)
    review = run([CODE], CONFIG, model)
    assert review.findings[0].status == Status.UNCHECKED
    assert decide(review, CONFIG).outcome == Outcome.BLOCKED


def test_a_failed_second_opinion_makes_the_review_incomplete() -> None:
    minor = PROBLEM.model_copy(update={"severity": "medium"})
    decision = decide(run([CODE], CONFIG, Scripted(correctness=[minor], doubt=DOWN)), CONFIG)
    assert (decision.outcome, decision.may_merge) == (Outcome.INCOMPLETE, False)


def test_the_same_problem_is_reported_once() -> None:
    model = Scripted(
        correctness=[PROBLEM], security=[PROBLEM], doubt=[verdict(1), verdict(2, "duplicate", duplicate_of=1)]
    )
    assert len(run([CODE], CONFIG, model).findings) == 1


@pytest.mark.parametrize(
    "answers",
    [
        [verdict(1, "duplicate", duplicate_of=2), verdict(2, "duplicate", duplicate_of=1)],
        [verdict(1, "refuted"), verdict(2, "duplicate", duplicate_of=1)],
        [verdict(1, "refuted"), verdict(2, "duplicate", duplicate_of=2)],
        [verdict(1, "refuted"), verdict(2, "duplicate", duplicate_of=9)],
    ],
)
def test_a_problem_cannot_vanish_as_a_duplicate_of_nothing(answers: list[Any]) -> None:
    model = Scripted(correctness=[PROBLEM], security=[PROBLEM], doubt=answers)
    assert len(run([CODE], CONFIG, model).findings) >= 1


SHELL = file("app.py", "x = a[0]", "os.system(cmd)")


@pytest.mark.parametrize("severity", ["low", "critical"])
def test_a_duplicate_never_lowers_the_severity(severity: str) -> None:
    minor = reported("x = a[0]", severity="low", line=1, title="Index")
    serious = reported("os.system(cmd)", severity="critical", line=2, title="Shell injection")
    answers = [verdict(1, severity="low"), verdict(2, "duplicate", duplicate_of=1, severity=severity)]
    review = run([SHELL], CONFIG, Scripted(correctness=[minor], security=[serious], doubt=answers))
    assert [(f.severity, f.title, f.status) for f in review.findings] == [
        ("critical", "Shell injection", Status.CONFIRMED)
    ]
    assert [f.title for f, _ in review.refuted] == ["Index"]
    assert decide(review, CONFIG).outcome == Outcome.BLOCKED


def test_a_less_severe_duplicate_joins_the_earlier_finding() -> None:
    minor = PROBLEM.model_copy(update={"severity": "low", "title": "Also"})
    answers = [verdict(1, severity="high"), verdict(2, "duplicate", duplicate_of=1, severity="low")]
    review = run([CODE], CONFIG, Scripted(correctness=[PROBLEM], security=[minor], doubt=answers))
    assert [(f.severity, f.title) for f in review.findings] == [("high", "It breaks")]
    assert review.refuted[0][1] == "Same problem as: It breaks"


def test_a_duplicate_from_the_tests_reviewer_stays_at_medium() -> None:
    minor = PROBLEM.model_copy(update={"severity": "low"})
    answers = [verdict(1, severity="low"), verdict(2, "duplicate", duplicate_of=1, severity="critical")]
    review = run([CODE], CONFIG, Scripted(correctness=[minor], tests=[PROBLEM], doubt=answers))
    assert [(f.severity, f.reviewer) for f in review.findings] == [("medium", "tests")]


def test_a_failed_reviewer_makes_the_review_incomplete() -> None:
    review = run([CODE], CONFIG, Scripted(security=DOWN))
    decision = decide(review, CONFIG)
    assert "security" in review.problems[0]
    assert (decision.outcome, decision.may_merge) == (Outcome.INCOMPLETE, False)
    assert decide(review, Config(on_incomplete="warn")).may_merge


def test_one_failed_reviewer_does_not_hide_the_others() -> None:
    review = run([CODE], CONFIG, Scripted(security=DOWN, correctness=[PROBLEM], doubt=[verdict(1)]))
    assert len(review.findings) == 1
    assert decide(review, Config(on_incomplete="warn")).outcome == Outcome.BLOCKED


def test_credentials_block_without_a_model_and_are_never_sent_to_one() -> None:
    leak = file("settings.py", f'TOKEN = "{FAKE_TOKEN}"')
    assert decide(run([leak], CONFIG, None), Config(on_incomplete="warn", block_at="critical")).outcome == "blocked"
    model = Scripted(correctness=[reported('TOKEN = "[REMOVED: GitHub token]"', path="settings.py")])
    run([leak], CONFIG, model)
    assert {"correctness", "security", "tests", "doubt"} == model.questions.keys()
    assert FAKE_TOKEN not in str(model.questions)


def test_without_a_key_the_review_says_so() -> None:
    review = run([CODE], CONFIG, None)
    assert "no API key" in review.problems[0]
    assert decide(review, CONFIG).outcome == Outcome.INCOMPLETE


def test_nothing_to_review() -> None:
    assert decide(run([], CONFIG, None), CONFIG).outcome == Outcome.PASSED


def test_findings_are_put_on_the_quoted_line() -> None:
    by_hint = place(reported("return items[0]", line=6), [CODE], "correctness")
    assert by_hint is not None
    assert by_hint.line == 5
    spaces = place(reported("  return   items[0]", line=1), [CODE], "correctness")
    assert spaces is not None
    assert spaces.line == 2


def test_a_quote_may_be_a_part_or_several_lines() -> None:
    for quote in ("def last(items)", "something else\n    return items[0]"):
        placed = place(reported(quote, line=5), [CODE], "correctness")
        assert placed is not None
        assert placed.line in (4, 5)
        assert placed.quote in ("def last(items):", "return items[0]")
    assert place(reported("items"), [CODE], "correctness") is None


@pytest.mark.parametrize("wrong", [reported("items.pop()"), reported(""), reported("return items[0]", path="b.py")])
def test_findings_about_other_code_are_dropped(wrong: object) -> None:
    review = run([CODE], CONFIG, Scripted(correctness=[wrong]))
    assert (review.findings, review.misplaced) == ([], ["It breaks"])


def test_an_invisible_character_does_not_hide_a_line() -> None:
    hidden = file("app.py", "return items[0]\u200b  # fine")
    assert place(reported("return items[0]  # fine"), [hidden], "correctness") is not None


@pytest.mark.parametrize("answer", [[verdict(1, severity="critical")], DOWN])
def test_missing_tests_never_block(answer: list[Any] | Exception) -> None:
    model = Scripted(tests=[PROBLEM], doubt=answer)
    assert run([CODE], CONFIG, model).findings[0].severity == "medium"


def test_large_changes_are_split_and_never_silently_shortened() -> None:
    files = [file(f"{n}.py", "x" * 600) for n in range(5)] + [file("huge.py", "x" * 2000)]
    portions, problems, left_out = batches(files, Config(max_batch_chars=1300, max_batches=2))
    assert [[f.path for f in portion] for portion in portions] == [["0.py", "1.py"], ["2.py", "3.py"]]
    assert problems == ["huge.py is too large to review", "The change is too large: 1 files were not reviewed: 4.py"]
    assert left_out == ["huge.py", "4.py"]


@pytest.mark.parametrize("model", [Scripted(), None])
def test_even_warn_does_not_let_a_file_through_that_was_too_large(model: Scripted | None) -> None:
    warn = Config(on_incomplete="warn", max_batch_chars=1000)
    review = run([CODE, file("huge.py", "x" * 2000)], warn, model)
    assert review.oversized == ["huge.py"]
    assert decide(review, warn).may_merge is False


def test_a_large_ignored_file_is_no_problem() -> None:
    warn = Config(on_incomplete="warn", max_batch_chars=1000, ignore=["*.lock"])
    review = run([CODE, replace(file("uv.lock", "x" * 2000), ignored=True)], warn, Scripted())
    assert (review.problems, review.oversized) == ([], [])
    assert decide(review, warn).may_merge


def test_every_portion_is_reviewed() -> None:
    files = [file("app.py", "    return items[0]"), file("b.py", "y" * 970)]
    model = Scripted(correctness=[PROBLEM], doubt=[verdict(1)])
    review = run(files, Config(max_batch_chars=1000), model)
    assert len(model.questions["correctness"]) == 2
    assert len(review.findings) == 1


def test_the_author_cannot_close_the_frame_around_the_diff() -> None:
    model = Scripted()
    run([CODE], CONFIG, model)
    run([CODE], CONFIG, model)
    first, second = (question.split("\n")[0] for question in model.questions["security"])
    assert first.startswith("<diff-")
    assert first != second


def test_the_worst_comes_first() -> None:
    model = Scripted(
        correctness=[reported("def first(items):"), PROBLEM],
        doubt=[verdict(1, severity="low"), verdict(2, severity="critical")],
    )
    assert [f.severity for f in run([CODE], CONFIG, model).findings] == ["critical", "low"]


@pytest.mark.parametrize(("severity", "outcome"), [("medium", "passed"), ("high", "blocked"), ("critical", "blocked")])
def test_the_limit_for_blocking(severity: str, outcome: str) -> None:
    assert decide(Review(findings=[finding(severity=severity)]), CONFIG).outcome == outcome


def test_a_binary_file_makes_the_review_incomplete() -> None:
    model = Scripted()
    review = run([FileDiff("logo.png", (), binary=True)], CONFIG, model)
    assert review.problems == ["logo.png is binary: only searched for credentials"]
    assert model.questions == {}


def test_even_warn_does_not_let_an_unread_binary_file_through() -> None:
    warn = Config(on_incomplete="warn")
    decision = decide(run([FileDiff("logo.png", (), binary=True)], warn, None), warn)
    assert (decision.outcome, decision.may_merge) == (Outcome.INCOMPLETE, False)


def test_an_ignored_binary_file_is_no_problem() -> None:
    config = Config(ignore=["*.png"])
    review = run([FileDiff("logo.png", (), binary=True, ignored=True)], config, Scripted())
    assert (review.problems, review.ignored, review.binary) == ([], ["logo.png"], ["logo.png"])
    assert decide(review, config).outcome == Outcome.PASSED


def test_a_credential_in_a_binary_file_is_found() -> None:
    hidden = replace(file("a.js", "// x", f"const t = '{FAKE_TOKEN}';"), binary=True)
    model = Scripted()
    decision = decide(run([hidden], Config(on_incomplete="warn"), model), Config(on_incomplete="warn"))
    assert [(f.path, f.line, f.reviewer) for f in decision.blocking] == [("a.js", 2, "secrets")]
    assert model.questions == {}


def test_ignored_files_are_searched_for_credentials_but_not_reviewed() -> None:
    lock = replace(file("deps/creds.lock", f"token = {FAKE_TOKEN}"), ignored=True)
    model = Scripted()
    review = run([lock, CODE], CONFIG, model)
    assert [(f.path, f.reviewer) for f in review.findings] == [("deps/creds.lock", "secrets")]
    assert review.ignored == ["deps/creds.lock"]
    assert all("creds.lock" not in question for questions in model.questions.values() for question in questions)
