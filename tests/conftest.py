from __future__ import annotations

from pathlib import Path

import pytest

from reviewgate.diff import FileDiff, git, parse

# Put together here, so that no scanner mistakes this repository for one that leaks a token.
FAKE_TOKEN = "ghp" + "_" + "a1B2" * 9
KEY_BEGIN, KEY_END = ("-----" + word + " RSA PRIVATE KEY-----" for word in ("BEGIN", "END"))


class Repository:
    """A real git repository in a temporary folder."""

    def __init__(self, path: Path) -> None:
        self.path = path
        git(path, "init", "--quiet", "--initial-branch=main")
        for key, value in {"user.name": "test", "user.email": "test@example.com", "commit.gpgsign": "false"}.items():
            git(path, "config", key, value)

    def commit(self, files: dict[str, str | bytes | None]) -> str:
        for name, content in files.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                target.unlink()
            else:
                target.write_bytes(content.encode() if isinstance(content, str) else content)
        git(self.path, "add", "--all")
        git(self.path, "commit", "--quiet", "--no-verify", "--allow-empty", "-m", "change")
        return git(self.path, "rev-parse", "HEAD").strip()


@pytest.fixture
def repository(tmp_path: Path) -> Repository:
    return Repository(tmp_path)


def file(path: str = "app.py", *added: str) -> FileDiff:
    return parse(path, "\n".join([f"@@ -0,0 +1,{len(added)} @@", *(f"+{line}" for line in added)]))
