"""Finds credentials by pattern. Needs no model, and runs first so that a model never receives them."""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import partial

from reviewgate.diff import FileDiff
from reviewgate.findings import Finding, Status

SENSITIVE_NAME = r"(?:password|passwd|secret|secret_?key|token|api_?key|access_?key|private_?key|auth_?key)"
# Tokens that are public by design: a page cursor in an API answer, the token of a form against CSRF.
PUBLIC_PREFIX = r"(?<!page)(?<!page_)(?<!csrf)(?<!csrf_)"
# At least eight characters with a digit, and not a reference or a placeholder.
PLACEHOLDER = r"(?i:[^\s\"']*(?:example|placeholder|changeme|your|dummy|xxxx|redacted|removed))"
SENSITIVE_VALUE = rf"""(?![$<{{%\[]|{PLACEHOLDER})(?=[^\s"']*\d)[^\s"']{{8,}}"""

PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "Anthropic key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "OpenAI key": re.compile(r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})"),
    "Stripe key": re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    "Google API key": re.compile(r"\bAIza[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])"),
    "Slack token": re.compile(r"\b(?:xox[abcdeprs](?:\.xox[abcdeprs])?|xapp-\d)-[A-Za-z0-9-]{10,}"),
    "password in a URL": re.compile(r"(?<=://)[^\s:/@\"']*:(?![${<\[])[^\s/@\"']{8,}(?=@)"),
    # A name that says what it holds, then a value with a digit. Only the value is removed.
    "secret in an assignment": re.compile(
        rf"""(?i)(?<![A-Za-z0-9])[A-Za-z0-9_.-]*{PUBLIC_PREFIX}{SENSITIVE_NAME}["']?\]?\s*(?:=|:|=>)\s*(?P<quote>["'])"""
        rf"""(?P<secret>{SENSITIVE_VALUE})(?P=quote)"""
    ),
    "secret in an environment file": re.compile(
        rf"""^\s*(?:export\s+)?[A-Z0-9_]*{SENSITIVE_NAME.upper()}=(?P<secret>{SENSITIVE_VALUE})\s*$"""
    ),
}
# Kinds that only say "this looks like a secret". A line that a specific pattern finds is reported once.
GENERIC = ("secret in an assignment", "secret in an environment file")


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
        text = pattern.sub(partial(_removed, kind=kind), text)
    return text


def _removed(match: re.Match[str], *, kind: str) -> str:
    """The match without its secret. Where a pattern names the secret, the rest stays readable for the reviewers."""
    if "secret" not in match.re.groupindex:
        return f"[REMOVED: {kind}]"
    start, end = (position - match.start() for position in match.span("secret"))
    return f"{match[0][:start]}[REMOVED: {kind}]{match[0][end:]}"


def _kinds(text: str) -> list[str]:
    kinds = [kind for kind, pattern in PATTERNS.items() if pattern.search(text)]
    specific = [kind for kind in kinds if kind not in GENERIC]
    return specific or kinds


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
        for kind in _kinds(line.text)
    ]
    return findings, [_clean(file) for file in files]
