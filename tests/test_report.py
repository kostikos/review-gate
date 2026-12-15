from __future__ import annotations

import pytest

from reviewgate.config import Config
from reviewgate.findings import Status
from reviewgate.gate import decide
from reviewgate.report import code, comment, log_commands, plain, summary
from reviewgate.review import Review
from tests.conftest import finding

CONFIG = Config()


@pytest.mark.parametrize(
    ("hostile", "forbidden"),
    [
        ("![x](https://evil.example/?leak=1)", ["![x](", "https://"]),
        ("<img src=https://evil.example>", ["<img", "https://"]),
        ("<!-- review-gate:summary -->", ["<!--"]),
        ("thanks @octocat", ["@octocat"]),
        ("see www.evil.example", ["www.evil"]),
        ("one\n\n## Approved\n", ["\n"]),
        ("a | b", [" | "]),
        ("https:``//evil.example and www``.evil.example", ["https://", "www.evil"]),
    ],
)
def test_text_of_a_model_cannot_do_anything_on_the_page(hostile: str, forbidden: list[str]) -> None:
    text = plain(hostile)
    assert [part for part in forbidden if part in text] == []


def test_code_in_a_text_stays_code() -> None:
    assert plain("call `a_b(*x)` now") == "call `a_b(*x)` now"
    assert plain("an `open span with <b>") == "an 'open span with &lt;b&gt;"


def test_inline_code_cannot_be_ended_by_its_content() -> None:
    assert code("a ``b`` c") == "``` a ``b`` c ```"


def test_summary_of_a_blocked_change() -> None:
    other = finding(severity="low", title="Rare case", path="a|b.py")
    review = Review(findings=[finding(), other], refuted=[(finding(title="Wrong idea"), "Not possible.")])
    text = summary(review, decide(review, CONFIG))
    assert "please fix" in text
    assert "| ⛔ | high | correctness | `app.py:1` | It breaks |" in text
    assert "|  | low |" in text
    assert "a\\|b.py:1" in text
    assert "1 dropped after the second opinion" in text
    assert "Wrong idea — Not possible." in text


def test_summary_names_what_was_not_reviewed() -> None:
    review = Review(problems=["huge.py is too large to review"])
    text = summary(review, decide(review, CONFIG))
    assert "not complete" in text
    assert "huge.py is too large" in text


def test_pipes_in_code_are_escaped_only_in_a_table() -> None:
    piped = finding(title="Returns `int | None`", suggestion="Use `int | str`.")
    assert "`int | str`" in comment(piped)
    assert "`int \\| None` |" in summary(Review(findings=[piped]), decide(Review(), CONFIG))


def test_every_foreign_text_is_made_harmless() -> None:
    bad = "@octocat <img src=x>"
    hostile = finding(title=bad, explanation=bad, suggestion=bad)
    review = Review(findings=[hostile], refuted=[(hostile, bad)], problems=[bad], misplaced=[bad])
    for text in (comment(hostile), summary(review, decide(review, CONFIG))):
        assert "octocat" in text
        assert "@octocat" not in text
        assert "<img" not in text


def test_summary_shows_what_was_ignored() -> None:
    assert "- Invented" in summary(Review(misplaced=["Invented"]), decide(Review(), CONFIG))


def test_summary_without_findings() -> None:
    assert "nothing that blocks" in summary(Review(), decide(Review(), CONFIG))


def test_comment() -> None:
    assert "Suggestion" not in comment(finding())
    assert "**Suggestion:** Check it." in comment(finding(suggestion="Check it."))
    assert "No second opinion" in comment(finding(status=Status.UNCHECKED))
    assert "No second opinion" not in comment(finding(status=Status.CERTAIN))


def test_log_commands_cannot_be_injected() -> None:
    hostile = finding(path="a,line=9::x.py", title="50% off\n::set-output name=x::y")
    review = Review(findings=[hostile, finding(severity="low")], problems=["a\n::x::y is binary"])
    first, second, third = log_commands(review, decide(review, CONFIG))
    assert first == (
        "::error file=a%2Cline=9%3A%3Ax.py,line=1,title=high (correctness)::50%25 off%0A::set-output name=x::y"
    )
    assert second.startswith("::warning file=app.py")
    assert third == "::warning title=Not reviewed::a%0A::x::y is binary"


def test_a_finding_keeps_its_identity_when_it_moves() -> None:
    assert finding(line=1).fingerprint == finding(line=40, title="Other words", quote="x  =  items[0]").fingerprint
    assert finding().fingerprint != finding(path="b.py").fingerprint


def test_ignored_files_are_named() -> None:
    review = Review(ignored=["uv.lock"])
    assert "searched for credentials, as the settings say:**\n- `uv.lock`" in summary(review, decide(review, CONFIG))
