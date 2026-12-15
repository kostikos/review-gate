"""Finds credentials by pattern. Needs no model, and runs first so that a model never receives them."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

from reviewgate.diff import FileDiff, Line
from reviewgate.findings import Finding, Severity, Status

# Known formats: a match is a credential.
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
    "JSON Web Token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "password in a URL": re.compile(r"(?<=://)[^\s:/@\"']*:(?![${<\[])[^\s/@\"']{8,}(?=@)"),
}

# Guesses: a name that says it holds a secret, and a value that looks like one. Only the value is removed.
NAME = r"(?P<name>[A-Za-z][A-Za-z0-9_.-]*)"
GUESSES = {
    "secret in an assignment": re.compile(
        rf"""(?<![A-Za-z0-9_.-]){NAME}["']?\]?\s*(?:=|:|=>)\s*(?P<quote>["'])(?P<secret>[^"'\s]{{8,}})(?P=quote)"""
    ),
    # .env, YAML, INI and shell files: no quotes around the value.
    "secret in a setting": re.compile(
        rf"""^\s*(?:export\s+)?{NAME}\s*[:=]\s*(?P<secret>[^\s"'#(){{}}\[\];,]{{8,}})\s*(?:#.*)?$"""
    ),
    "password in a connection string": re.compile(
        r"""(?i)(?<![A-Za-z0-9_])(?P<name>password|pwd)\s*=\s*(?P<secret>[^;"'\s(){}\[\]]{4,})(?=\s*;|["'])"""
    ),
    "bearer token": re.compile(r"""(?i)\bbearer\s+(?P<secret>[A-Za-z0-9._~+/-]{20,}=*)"""),
}
SECRET_WORDS = {"password", "passwd", "pass", "pwd", "passphrase", "secret", "token", "apikey", "credentials"}
KEY_WORDS = {"api", "secret", "access", "private", "auth", "signing", "encryption", "master"}  # before "key"
# Names of values that are no secret: test data, page cursors, tokens against CSRF, limits.
HARMLESS_NAME = {"test", "tests", "expected", "example", "sample", "dummy", "fake", "mock", "next", "page", "cursor"}
HARMLESS_NAME |= {"continuation", "csrf", "xsrf", "public", "publishable", "max", "min", "type", "length", "url"}
HARMLESS_VALUE = re.compile(
    r"(?i)^[$<{%\[]|^\d+$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^(?:sk|pk|rk)_test_|^pk_live_|example|placeholder|changeme|your|dummy|fake|mock|sample|test"
    r"|xxxx|redacted|removed|secret|password"
)
SETTINGS_FILE = re.compile(r"(?i)(?:^|/)(?:\.env[^/]*|[^/]*\.(?:env|ya?ml|ini|cfg|conf|properties|sh))$")
TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|spec|fixtures?|testdata)/|(?:^|/)test_[^/]*$|[._-]test\.\w+$")
ALLOW = re.compile(r"(?i)review-gate:\s*allow")
MIN_ENTROPY = 3.0  # bits per character: "page-0000002" has 2.4, "a1b2c3d4e5f6" has 3.6


def _words(name: str) -> list[str]:
    return [word.lower() for word in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)]


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def _plausible(kind: str, match: re.Match[str], path: str) -> bool:
    secret = match["secret"]
    if HARMLESS_VALUE.search(secret) or (kind != "password in a connection string" and _entropy(secret) < MIN_ENTROPY):
        return False
    if kind == "bearer token":
        return True
    if kind == "password in a connection string":
        return ";" in match.string
    words = _words(match["name"]) or [""]
    key = len(words) > 1 and words[-1] == "key" and words[-2] in KEY_WORDS
    if not (words[-1] in SECRET_WORDS or key) or HARMLESS_NAME & set(words) or not re.search(r"\d", secret):
        return False
    # Outside settings files only constants look like settings; `token = make_token1` is code.
    return kind != "secret in a setting" or bool(SETTINGS_FILE.search(path)) or match["name"].isupper()


def _guesses(text: str, path: str = "") -> list[tuple[str, re.Match[str]]]:
    return [
        (kind, match)
        for kind, pattern in GUESSES.items()
        for match in pattern.finditer(text)
        if _plausible(kind, match, path)
    ]


KEY_END = re.compile(r"-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")
KEY_ON_ONE_LINE = re.compile(rf"{PATTERNS['private key'].pattern}.*?(?:{KEY_END.pattern}|$)")
# A line of a key in a file, or in source code with quotes and line breaks around it.
KEY_BODY = re.compile(r"""[\s"'`+,(]*[A-Za-z0-9+/=]{16,}(?:\\[rn]|[\s"'`+,.)\\])*""")
KEY_REST = re.compile(r"""[\s"'`+,(]*[A-Za-z0-9+/=]*(?:\\[rn]|[\s"'`+,.)\\])*""")
KEY_HEADER = re.compile(r"\s*(?:Proc-Type|DEK-Info|Version|Comment): .*")
# The hunk can lie in the middle of a key. Full lines of a key have 64 or 70 characters with upper and lower case.
FULL_KEY_LINE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])\s*[A-Za-z0-9+/]{64,76}\s*")


def redact(text: str, path: str = "") -> str:
    text = KEY_ON_ONE_LINE.sub("[REMOVED: private key]", text)
    for kind, pattern in PATTERNS.items():
        text = pattern.sub(f"[REMOVED: {kind}]", text)
    # From the end, so that the positions of earlier matches stay valid.
    for kind, match in sorted(_guesses(text, path), key=lambda found: found[1].start("secret"), reverse=True):
        start, end = match.span("secret")
        text = f"{text[:start]}[REMOVED: {kind}]{text[end:]}"
    return text


def _kinds(text: str, path: str) -> list[tuple[str, bool]]:
    """The kinds of credential on a line, and whether each is certain. A known format makes guesses unnecessary."""
    known = [(kind, True) for kind, pattern in PATTERNS.items() if pattern.search(text)]
    return known or list(dict.fromkeys((kind, False) for kind, _ in _guesses(text, path)))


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
    cleaned = ["[REMOVED: private key]" if i in inside else redact(text, file.path) for i, text in enumerate(texts)]
    return file.with_texts(cleaned)


def _finding(file: FileDiff, line: Line, kind: str, certain: bool) -> Finding:
    severity: Severity = "critical"
    status, title = Status.CERTAIN, f"This line contains a credential ({kind})"
    if not certain and ALLOW.search(line.text):
        severity, status, title = "low", Status.PROBABLE, f"{title}, allowed by a comment"
    elif not certain and TEST_PATH.search(file.path):
        severity, status, title = "medium", Status.PROBABLE, f"{title} in test code"
    return Finding(
        path=file.path,
        line=line.number or 1,
        severity=severity,
        reviewer="secrets",
        title=title,
        explanation="Whoever can read the repository can use it, also after it is deleted in a later commit.",
        suggestion="Revoke it, create a new one and read that from the environment or a secret store.",
        quote=redact(line.text, file.path),
        status=status,
    )


def scan(files: Sequence[FileDiff]) -> tuple[list[Finding], list[FileDiff]]:
    """Returns the findings and the same files without the secrets.

    A known format always blocks. A guess blocks too, except in test code, where it is a medium finding, and on a line
    with the comment `review-gate: allow`, where it is a low one. Its value is removed from the text either way.
    """
    findings = [
        _finding(file, line, kind, certain)
        for file in files
        for line in file.added
        for kind, certain in _kinds(line.text, file.path)
    ]
    return findings, [_clean(file) for file in files]
