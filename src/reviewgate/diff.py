"""Reads a change from git, line by line."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path

HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
CONTEXT_LINES = 20
# GitHub accepts comments only on lines it shows, and it shows three lines around a change.
COMMENT_DISTANCE = 3


class GitError(RuntimeError):
    pass


@dataclass(frozen=True)
class Line:
    kind: str  # "+", "-" or " "
    number: int | None  # in the new version; None for a removed line
    text: str


@dataclass(frozen=True)
class FileDiff:
    path: str
    lines: tuple[Line, ...]
    binary: bool = False  # git shows no diff; `lines` then hold the readable text of the new content, all as added
    ignored: bool = False  # matched by `ignore` in the settings: searched for credentials, but not reviewed

    @property
    def added(self) -> list[Line]:
        return [line for line in self.lines if line.kind == "+"]

    @property
    def commentable(self) -> dict[int, str]:
        """New-version lines, by number, that a finding may point at: changed ones and their close neighbours."""
        changed = [i for i, line in enumerate(self.lines) if line.kind != " "]
        near = {i + offset for i in changed for offset in range(-COMMENT_DISTANCE, COMMENT_DISTANCE + 1)}
        return {line.number: line.text for i, line in enumerate(self.lines) if line.number is not None and i in near}

    def render(self) -> str:
        body = "\n".join(
            f"{line.number if line.number is not None else '':>6} {line.kind} {line.text}" for line in self.lines
        )
        return f"### {self.path}\n{body}"

    def with_texts(self, texts: Sequence[str]) -> FileDiff:
        return replace(self, lines=tuple(replace(x, text=t) for x, t in zip(self.lines, texts, strict=True)))


def git(repo: Path, *arguments: str, errors: str = "replace") -> str:
    done = subprocess.run(["git", "-C", str(repo), *arguments], capture_output=True, check=False)
    if done.returncode != 0:
        raise GitError(done.stderr.decode(errors="replace").strip() or f"git {arguments[0]} failed")
    return done.stdout.decode(errors=errors)


def resolve(repo: Path, revision: str) -> str:
    """The commit id. Also makes sure that a revision starting with a dash is not read as an option."""
    return git(repo, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}").strip()


def read_file(repo: Path, commit: str, path: str) -> str | None:
    """The file at that commit, or None if it does not exist there."""
    if not git(repo, "ls-tree", "--name-only", commit, "--", f":(literal){path}").strip():
        return None
    return git(repo, "show", f"{commit}:{path}")


def parse(path: str, patch: str) -> FileDiff:
    """Parse the patch of one file. The line counts in the hunk header say where a hunk ends, not the text in it."""
    lines: list[Line] = []
    old_left = new_left = number = 0
    binary = False
    for raw in patch.split("\n"):
        if old_left <= 0 and new_left <= 0:
            binary = binary or raw.startswith("Binary files ")
            if match := HUNK.match(raw):
                old_left = int(match[1] or 1)
                number = int(match[2])
                new_left = int(match[3] or 1)
            continue
        kind, text = raw[:1] or " ", raw[1:].removesuffix("\r")
        if kind == "\\":  # "\ No newline at end of file"
            continue
        if kind in "+ ":
            lines.append(Line(kind, number, text))
            number += 1
            new_left -= 1
        else:
            lines.append(Line(kind, None, text))
        if kind in "- ":
            old_left -= 1
    return FileDiff(path, tuple(lines), binary=binary)


def changes(repo: Path, base: str, head: str, ignore: Sequence[str] = ()) -> list[FileDiff]:
    """What `head` changed since it left `base`, without deleted files."""
    target, new = resolve(repo, base), resolve(repo, head)
    span = f"{target}...{new}"
    common = [
        # Attributes of the base: a change could otherwise call its own code binary and so hide it.
        f"--attr-source={target}",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--ignore-submodules=none",
        "--diff-filter=AMT",
    ]
    # A name does not have to be valid UTF-8. It has to survive the way back to git, or the file would be missing.
    names = git(repo, *common, "--name-only", "-z", span, errors="surrogateescape").split("\0")
    files = []
    for name in filter(None, names):
        file = parse(_readable(name), git(repo, *common, f"-U{CONTEXT_LINES}", span, "--", f":(literal){name}"))
        # Ignored files are still searched for credentials: `ignore` saves the reviewers' time, not a secret.
        file = replace(file, ignored=any(fnmatchcase(name, pattern) for pattern in ignore))
        files.append(_readable_content(repo, new, name, file) if file.binary else file)
    return [file for file in files if file.lines or file.binary]


def _readable_content(repo: Path, commit: str, name: str, file: FileDiff) -> FileDiff:
    """The text that can be read from a binary file, as added lines.

    Git calls a file binary as soon as it contains a NUL byte, so a source file could hide a credential that way.
    This text is searched for credentials like any other change, though no reviewer sees it.
    """
    text = git(repo, "cat-file", "blob", f"{commit}:{name}", errors="ignore").replace("\0", "")
    return replace(
        file, lines=tuple(Line("+", number, line) for number, line in enumerate(text.removesuffix("\n").split("\n"), 1))
    )


def _readable(name: str) -> str:
    return name.encode(errors="surrogateescape").decode(errors="replace")
