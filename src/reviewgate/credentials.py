"""Finds credentials by pattern. Needs no model, and runs first so that a model never receives them."""

from __future__ import annotations

import re
from collections.abc import Sequence

from reviewgate.diff import FileDiff
from reviewgate.findings import Finding, Status

PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "Anthropic key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "password in a URL": re.compile(r"(?<=://)[^\s:/@\"']*:(?![${<\[])[^\s/@\"']{8,}(?=@)"),
}


KEY_END = re.compile(r"-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")
KEY_ON_ONE_LINE = re.compile(rf"{PATTERNS['private key'].pattern}.*?(?:{KEY_END.pattern}|$)")
# A line of a key in a file, or in source code with quotes and line breaks around it.
KEY_BODY = re.compile(r"""[\s"'`+,(]*[A-Za-z0-9+/=]{16,}(?:\\[rn]|[\s"'`+,.)\\])*""")
KEY_REST = re.compile(r"""[\s"'`+,(]*[A-Za-z0-9+/=]*(?:\\[rn]|[\s"'`+,.)\\])*""")
KEY_HEADER = re.compile(r"\s*(?:Proc-Type|DEK-Info|Version|Comment): .*")
# The hunk can lie in the middle of a key. Full lines of a key have 64 or 70 characters with upper and lower case.
FULL_KEY_LINE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])\s*[A-Za-z0-9+/]{64,76}\s*")


def redact(text: str) -> str:
    text = KEY_ON_ONE_LINE.sub("[REMOVED: private key]", text)
    for kind, pattern in PATTERNS.items():
        text = pattern.sub(f"[REMOVED: {kind}]", text)
    return text


def _key_lines(texts: Sequence[str]) -> set[int]:
    """The positions of lines that belong to a private key. Only its first and last line have a recognisable form."""
    found = {i for i, text in enumerate(texts) if FULL_KEY_LINE.fullmatch(text)}
    for start, text in enumerate(texts):
        begins, ends = PATTERNS["private key"].search(text), KEY_END.search(text)
        if begins and not ends:
            found |= set(_body(texts, range(start + 1, len(texts))))
        elif ends and not begins:
            found |= {start, *_body(texts, range(start - 1, -1, -1))}
    return found


def _body(texts: Sequence[str], positions: range) -> list[int]:
    """Walk from a marker into the key and stop at the first line that cannot be part of it."""
    result: list[int] = []
    for position in positions:
        text = texts[position]
        # The last line of a key can be short. Other short lines are more likely code.
        last = any(KEY_END.search(texts[i]) for i in (position - 1, position + 1) if 0 <= i < len(texts))
        if not (KEY_BODY.fullmatch(text) or KEY_HEADER.fullmatch(text) or (last and KEY_REST.fullmatch(text))):
            if text.strip():
                break
            continue
        result.append(position)
    return result


def _clean(file: FileDiff) -> FileDiff:
    texts = [line.text for line in file.lines]
    inside = _key_lines(texts)
    return file.with_texts(["[REMOVED: private key]" if i in inside else redact(text) for i, text in enumerate(texts)])


def scan(files: Sequence[FileDiff]) -> tuple[list[Finding], list[FileDiff]]:
    """Returns the findings and the same files without the secrets."""
    findings = [
        Finding(
            path=file.path,
            line=line.number or 1,
            severity="critical",
            reviewer="secrets",
            title=f"This line contains a credential ({kind})",
            explanation="Whoever can read the repository can use it, also after it is deleted in a later commit.",
            suggestion="Revoke it, create a new one and read that from the environment or a secret store.",
            quote=redact(line.text),
            status=Status.CERTAIN,
        )
        for file in files
        for line in file.added
        for kind, pattern in PATTERNS.items()
        if pattern.search(line.text)
    ]
    return findings, [_clean(file) for file in files]
