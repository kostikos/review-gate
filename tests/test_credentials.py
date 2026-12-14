from __future__ import annotations

import pytest

from reviewgate.credentials import PATTERNS, redact, scan
from reviewgate.diff import parse
from reviewgate.findings import Status
from tests.conftest import FAKE_TOKEN, KEY_BEGIN, KEY_END, file

EXAMPLES = {
    "private key": KEY_BEGIN,
    "AWS access key": "AK" + "IA" + "ABCDEFGH12345678",
    "GitHub token": FAKE_TOKEN,
    "GitLab token": "glp" + "at-" + "a1B2c3D4e5F6g7H8i9J0",
    "Anthropic key": "sk-" + "ant-" + "a1B2c3D4e5F6g7H8i9J0",
    "Slack token": "xo" + "xb-" + "123456789012-abcdef",
    "password in a URL": "postgresql://app:" + "Tr0ub4dor3" + "@db.example.com/app",
}


def test_every_pattern_has_an_example() -> None:
    assert EXAMPLES.keys() == PATTERNS.keys()


@pytest.mark.parametrize("kind", EXAMPLES)
def test_credentials_are_found_and_removed(kind: str) -> None:
    secret = EXAMPLES[kind]
    [finding], [clean] = scan([file("config.py", "import os", f'VALUE = "{secret}"')])
    assert (finding.line, finding.severity, finding.status) == (2, "critical", Status.CERTAIN)
    assert kind in finding.title
    assert secret not in clean.render()
    assert secret not in finding.model_dump_json()


@pytest.mark.parametrize("login", [":" + "Tr0ub4dor3", "app:" + "Tr0ub{4}$dor<3>"])
def test_unusual_passwords_in_a_url(login: str) -> None:
    assert len(scan([file("a.py", f"redis://{login}@cache:6379")])[0]) == 1


def test_a_private_key_in_php_code() -> None:
    _, [clean] = scan([file("key.php", f"$key = '{KEY_BEGIN}\\r\\n' .", f"    '{BODY[0]}\\r\\n' .", "run();")])
    assert BODY[0] not in clean.render()
    assert clean.lines[-1].text == "run();"


@pytest.mark.parametrize(
    "text",
    [
        'token = os.environ["GITHUB_TOKEN"]',
        "postgresql://app:${DB_PASSWORD}@db/app",
        "https://example.com:8080/path?mail=a@example.com",
        "sk-ant-...",
        "postgresql://app:app@localhost/app",
    ],
)
def test_placeholders_are_no_credentials(text: str) -> None:
    assert scan([file("README.md", text)])[0] == []
    assert redact(text) == text


BODY = ["MIIEowIBAAKCAQEA" + "aB3/" * 12, "Zx9+" * 16, "Q2w="]


def test_the_whole_private_key_is_removed() -> None:
    [finding], [clean] = scan([file("key.pem", KEY_BEGIN, *BODY, KEY_END, "after")])
    assert finding.line == 1
    assert not any(part in clean.render() for part in BODY)
    assert clean.lines[-1].text == "after"


def test_a_private_key_on_one_line() -> None:
    text = f'{{"key": "{KEY_BEGIN}\\n{BODY[0]}\\n{KEY_END}\\n", "project": "shop"}}'
    [finding], [clean] = scan([file("account.json", text)])
    assert BODY[0] not in clean.render() + finding.quote
    assert '"project": "shop"' in clean.render()


def test_a_private_key_in_source_code() -> None:
    lines = [f'KEY = ("{KEY_BEGIN}\\n"', *(f'    "{line}\\n"' for line in BODY), f'    "{KEY_END}")', "run()"]
    _, [clean] = scan([file("key.py", *lines)])
    assert not any(part in clean.render() for part in BODY)
    assert clean.lines[-1].text == "run()"


@pytest.mark.parametrize(
    "lines", [[KEY_BEGIN, "c2hvcnQgbGluZSBvbmx5"], [BODY[0], BODY[1]], [BODY[1], BODY[2], KEY_END]]
)
def test_a_change_in_the_middle_of_a_key(lines: list[str]) -> None:
    _, [clean] = scan([file("key.pem", *lines)])
    assert not any(part in clean.render() for part in [*BODY, "c2hvcnQ"])


def test_code_about_keys_stays_visible() -> None:
    code = [f'if line == "{KEY_BEGIN}":', "    return", "", "def next_function():", f'    assert "{KEY_END}" in text']
    _, [clean] = scan([file("a.py", *code)])
    assert [line.text for line in clean.lines][1:4] == code[1:4]


def test_removed_and_unchanged_lines_are_cleaned_but_not_reported() -> None:
    old = parse("a.py", f"@@ -1,2 +1,2 @@\n-A = '{FAKE_TOKEN}'\n+A = env('A')\n B = '{FAKE_TOKEN}'")
    findings, [clean] = scan([old])
    assert findings == []
    assert FAKE_TOKEN not in clean.render()
