from __future__ import annotations

import os

import pytest

from reviewgate.diff import GitError, changes, git, parse, read_file
from tests.conftest import Repository


def test_lines_carry_their_number_in_the_new_version(repository: Repository) -> None:
    base = repository.commit({"a.py": "one\ntwo\nthree\n"})
    repository.commit({"a.py": "one\nTWO\nthree\nfour\n"})
    [file] = changes(repository.path, base, "HEAD")
    assert [(line.kind, line.number, line.text) for line in file.lines] == [
        (" ", 1, "one"),
        ("-", None, "two"),
        ("+", 2, "TWO"),
        (" ", 3, "three"),
        ("+", 4, "four"),
    ]


def test_only_the_changes_of_the_branch_count(repository: Repository) -> None:
    """The base may have moved on. What others did there is not part of this change."""
    start = repository.commit({"a.py": "a\n"})
    repository.commit({"mine.py": "mine\n"})
    mine = repository.commit({})
    repository.commit({})
    git(repository.path, "checkout", "--quiet", "-b", "other", start)
    repository.commit({"theirs.py": "theirs\n", "a.py": "changed by them\n"})
    assert [file.path for file in changes(repository.path, "other", mine)] == ["mine.py"]


def test_code_that_looks_like_a_diff_header(repository: Repository) -> None:
    base = repository.commit({"a.sql": "-- old\nkeep\n"})
    repository.commit({"a.sql": "++ new\n@@ -1 +1 @@\nkeep\n"})
    [file] = changes(repository.path, base, "HEAD")
    assert [line.text for line in file.added] == ["++ new", "@@ -1 +1 @@"]
    assert file.lines[-1].text == "keep"


@pytest.mark.parametrize("name", ["with space.py", "ünïcode.py", 'quote".py', "[a].py", "tab\t.py", "-dash.py"])
def test_unusual_file_names(repository: Repository, name: str) -> None:
    base = repository.commit({"a.py": "a\n"})
    repository.commit({name: "new\n", "a.py": "changed\n"})
    files = {file.path: file for file in changes(repository.path, base, "HEAD")}
    assert [line.text for line in files[name].lines] == ["new"]


def test_a_link_that_becomes_a_binary_file(repository: Repository) -> None:
    (repository.path / "tool").symlink_to("other")
    base = repository.commit({})
    (repository.path / "tool").unlink()
    repository.commit({"tool": b"\x7fELF\x00"})
    [file] = changes(repository.path, base, "HEAD")
    assert file.binary


def test_a_name_that_is_not_utf8(repository: Repository) -> None:
    """Written directly into the index, because not every file system accepts such a name."""
    base = repository.commit({"a.py": "a\n", "evil.txt": "evil()\n"})
    blob = git(repository.path, "rev-parse", "HEAD:evil.txt").strip()
    git(repository.path, "update-index", "--add", "--cacheinfo", f"100644,{blob},{os.fsdecode(b'caf\xe9.py')}")
    git(repository.path, "commit", "--quiet", "-m", "change")
    [file] = changes(repository.path, base, "HEAD")
    assert (file.path, file.added[0].text) == ("caf\ufffd.py", "evil()")


def test_a_submodule_cannot_be_hidden(repository: Repository) -> None:
    settings = '[submodule "lib"]\n\tpath = lib\n\turl = https://example.com/lib\n\tignore = all\n'
    commits = [repository.commit({".gitmodules": settings})]
    for commit in ("1" * 40, "2" * 40):
        git(repository.path, "update-index", "--add", "--cacheinfo", f"160000,{commit},lib")
        git(repository.path, "commit", "--quiet", "-m", "change")
        commits.append(git(repository.path, "rev-parse", "HEAD").strip())
    [file] = changes(repository.path, commits[1], commits[2])
    assert file.added[0].text == f"Subproject commit {'2' * 40}"


def test_what_is_left_out(repository: Repository) -> None:
    base = repository.commit({"gone.py": "x\n", "a.py": "a\n"})
    repository.commit({"gone.py": None, "empty.py": "", "uv.lock": "x\n", "docs/a.lock": "x\n", "a.py": "b\n"})
    files = changes(repository.path, base, "HEAD", ["*.lock"])
    assert sorted((file.path, file.ignored) for file in files) == [
        ("a.py", False),
        ("docs/a.lock", True),
        ("uv.lock", True),
    ]


def test_a_change_cannot_hide_its_code_as_binary(repository: Repository) -> None:
    base = repository.commit({"a.py": "a\n"})
    repository.commit({"a.py": "evil()\n", ".gitattributes": "*.py -diff\n"})
    files = {file.path: file for file in changes(repository.path, base, "HEAD")}
    assert [line.text for line in files["a.py"].added] == ["evil()"]


def test_binary_files_are_named_with_their_readable_text(repository: Repository) -> None:
    base = repository.commit({"a.py": "a\n"})
    repository.commit({"a.py": b"evil()\x00\n\xff\xfesecond\n"})
    [file] = changes(repository.path, base, "HEAD")
    assert (file.path, file.binary) == ("a.py", True)
    assert [(line.kind, line.number, line.text) for line in file.lines] == [("+", 1, "evil()"), ("+", 2, "second")]


def test_hunks_far_apart_keep_their_numbers(repository: Repository) -> None:
    lines = [f"line {n}" for n in range(1, 101)]
    base = repository.commit({"a.txt": "\n".join(lines) + "\n"})
    lines[9], lines[89] = "ten", "ninety"
    repository.commit({"a.txt": "\n".join(lines)})  # and without a line break at the end
    [file] = changes(repository.path, base, "HEAD")
    assert {line.number: line.text for line in file.added}[10] == "ten"
    assert {line.number: line.text for line in file.added}[90] == "ninety"
    assert not any(line.text.startswith(" No newline") for line in file.lines)


def test_comments_are_possible_only_close_to_a_change() -> None:
    context = [f" line {n}" for n in range(1, 11)]
    file = parse("a.py", "\n".join(["@@ -1,10 +1,11 @@", *context, "+new"]))
    assert sorted(file.commentable) == [8, 9, 10, 11]


@pytest.mark.parametrize("revision", ["missing", "--output=/tmp/x", ""])
def test_wrong_revisions_are_refused(repository: Repository, revision: str) -> None:
    repository.commit({"a.py": "a\n"})
    with pytest.raises(GitError):
        changes(repository.path, revision, "HEAD")


def test_read_file(repository: Repository) -> None:
    first = repository.commit({"a.py": "old\n"})
    repository.commit({"a.py": "new\n"})
    assert read_file(repository.path, first, "a.py") == "old\n"
    assert read_file(repository.path, first, "missing.py") is None
