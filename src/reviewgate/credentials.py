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
    "password in a URL": re.compile(r"(?<=://)[^\s:/@\"']+:[^\s/@\"'{}$<>]{8,}(?=@)"),
}


KEY_END = re.compile(r"-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")


def redact(text: str) -> str:
    for kind, pattern in PATTERNS.items():
        text = pattern.sub(f"[REMOVED: {kind}]", text)
    return text


def _clean(file: FileDiff) -> FileDiff:
    """Remove the secrets of a file. A private key has many lines, and only the first one has a recognisable form."""
    texts = []
    inside_key = False
    for line in file.lines:
        starts = PATTERNS["private key"].search(line.text) is not None
        if inside_key and not starts:
            texts.append("[REMOVED: private key]")
        else:
            texts.append(redact(line.text))
        inside_key = (inside_key or starts) and KEY_END.search(line.text) is None
    return file.with_texts(texts)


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
