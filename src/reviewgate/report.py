"""Turns a review into text. Titles and explanations come from a model that read foreign text, so they are untrusted."""

from __future__ import annotations

import re

from reviewgate.findings import Finding, Status
from reviewgate.gate import Decision, Outcome
from reviewgate.review import Review

HEADLINE = {
    Outcome.PASSED: "✅ review-gate: nothing that blocks the merge",
    Outcome.BLOCKED: "⛔ review-gate: please fix before merging",
    Outcome.INCOMPLETE: "⚠️ review-gate: the review is not complete",
}


def plain(text: str, limit: int = 600, *, table: bool = False) -> str:
    """No HTML, no images or links, no mentions and no line breaks: nothing that acts when somebody opens the page."""
    # Without pairs of backticks, or the text around an empty code span could join to a link after it was checked.
    parts = re.sub("``+", "", " ".join(text.split()))[:limit].split("`")
    if len(parts) % 2 == 0:  # an open code span: treat the last backtick as text
        parts[-2:] = [f"{parts[-2]}'{parts[-1]}"]
    return "".join(
        code(part, table=table) if i % 2 and part.strip() else _escaped(part) for i, part in enumerate(parts)
    )


def _escaped(text: str) -> str:
    text = re.sub(r"([\\*_\[\]()|~#])", r"\\\1", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("@", "@\u200b").replace("://", ":\u200b//").replace("www.", "www\u200b.")


def code(text: str, *, table: bool = False) -> str:
    """Inline code that its content cannot end. In a table, even a pipe in code would end the cell."""
    text = " ".join(text.split())[:200]
    ticks = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    padding = " " if "`" in text else ""
    result = f"{ticks}{padding}{text}{padding}{ticks}"
    return result.replace("|", "\\|") if table else result


def comment(finding: Finding) -> str:
    note = "" if finding.status != Status.UNCHECKED else "\n\n_No second opinion was available for this finding._"
    fix = f"\n\n**Suggestion:** {plain(finding.suggestion)}" if finding.suggestion else ""
    title = f"**{finding.severity} · {finding.reviewer}:** {plain(finding.title)}"
    return f"{title}\n\n{plain(finding.explanation)}{fix}{note}"


def summary(review: Review, decision: Decision) -> str:
    parts = [f"## {HEADLINE[decision.outcome]}"]
    if review.findings:
        rows = [
            f"| {'⛔' if f in decision.blocking else ''} | {f.severity} | {f.reviewer} "
            f"| {code(f'{f.path}:{f.line}', table=True)} | {plain(f.title, 200, table=True)} |"
            for f in review.findings
        ]
        parts.append("\n".join(["| | Severity | Reviewer | Place | Finding |", "|---|---|---|---|---|", *rows]))
    else:
        parts.append("No findings.")
    if review.problems:
        parts.append("**Not reviewed:**\n" + "\n".join(f"- {plain(problem)}" for problem in review.problems))
    if review.ignored:
        paths = "\n".join(f"- {code(path)}" for path in review.ignored)
        parts.append(f"**Only searched for credentials, as the settings say:**\n{paths}")
    if review.misplaced:
        titles = "\n".join(f"- {plain(title, 200)}" for title in review.misplaced)
        parts.append(f"**Ignored, because the quoted line is not part of the change:**\n{titles}")
    if review.refuted:
        dropped = "\n".join(f"- {plain(f.title, 200)} — {plain(reason, 200)}" for f, reason in review.refuted)
        title = f"{len(review.refuted)} dropped after the second opinion"
        parts.append(f"<details><summary>{title}</summary>\n\n{dropped}\n\n</details>")
    parts.append("_Automated review. It can miss problems, and it does not replace a person._")
    return "\n\n".join(parts)


def log_commands(review: Review, decision: Decision) -> list[str]:
    """GitHub Actions commands that show findings in the list of checks."""

    def escaped(text: str, *extra: str) -> str:
        for char in ("%", "\r", "\n", *extra):
            text = text.replace(char, f"%{ord(char):02X}")
        return text

    lines = [
        f"::{'error' if f in decision.blocking else 'warning'} "
        f"file={escaped(f.path, ':', ',')},line={f.line},title={escaped(f'{f.severity} ({f.reviewer})', ':', ',')}"
        f"::{escaped(f.title)}"
        for f in review.findings
    ]
    return lines + [f"::warning title=Not reviewed::{escaped(problem)}" for problem in review.problems]
