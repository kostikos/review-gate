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


def test_the_whole_private_key_is_removed() -> None:
    [finding], [clean] = scan([file("key.pem", KEY_BEGIN, "MIIEow", "IBAAKC", KEY_END, "after")])
    assert finding.line == 1
    assert "MIIEow" not in clean.render()
    assert "IBAAKC" not in clean.render()
    assert clean.lines[-1].text == "after"


def test_removed_and_unchanged_lines_are_cleaned_but_not_reported() -> None:
    old = parse("a.py", f"@@ -1,2 +1,2 @@\n-A = '{FAKE_TOKEN}'\n+A = env('A')\n B = '{FAKE_TOKEN}'")
    findings, [clean] = scan([old])
    assert findings == []
    assert FAKE_TOKEN not in clean.render()
