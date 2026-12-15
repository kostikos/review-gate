from __future__ import annotations

import pytest

from reviewgate.credentials import GENERIC, PATTERNS, redact, scan
from reviewgate.diff import parse
from reviewgate.findings import Status
from tests.conftest import FAKE_TOKEN, KEY_BEGIN, KEY_END, file

EXAMPLES = {
    "private key": KEY_BEGIN,
    "AWS access key": "AK" + "IA" + "ABCDEFGH12345678",
    "GitHub token": FAKE_TOKEN,
    "GitLab token": "glp" + "at-" + "a1B2c3D4e5F6g7H8i9J0",
    "Anthropic key": "sk-" + "ant-" + "a1B2c3D4e5F6g7H8i9J0",
    "OpenAI key": "sk-" + "proj-" + "Ab3d" * 12,
    "Stripe key": "sk_" + "live_" + "Ab3d" * 6,
    "Google API key": "AI" + "za" + "SyA1b2C3d4" * 3 + "E5f6G",
    "Slack token": "xo" + "xb-" + "123456789012-abcdef",
    "password in a URL": "postgresql://app:" + "Tr0ub4dor3" + "@db.example.com/app",
    "secret in an assignment": "DB_PASS" + 'WORD = "' + "Tr0ub4dor&3xyz" + '"',
    "secret in an environment file": "export API_TO" + "KEN=" + "a1b2c3d4e5f6",
}


def test_every_pattern_has_an_example() -> None:
    assert EXAMPLES.keys() == PATTERNS.keys()


@pytest.mark.parametrize("kind", EXAMPLES)
def test_credentials_are_found_and_removed(kind: str) -> None:
    secret = EXAMPLES[kind]
    line = secret if kind in GENERIC else f'VALUE = "{secret}"'
    [finding], [clean] = scan([file("config.py", "import os", line)])
    assert (finding.line, finding.severity, finding.status) == (2, "critical", Status.CERTAIN)
    assert kind in finding.title
    assert secret not in clean.render()
    assert secret not in finding.model_dump_json()


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("DB_PASS" + 'WORD = "Tr0ub4dor&3xyz"', "Tr0ub4dor&3xyz"),
        ("'client_sec" + "ret': 'a8f9b7c6d5e4'", "a8f9b7c6d5e4"),
        ('"api_key": "' + "9f8e7d6c5b4a3210" + '",', "9f8e7d6c5b4a3210"),
        ("$config['pass" + "word'] => 'S3cure!pass';", "S3cure!pass"),
        ("SECRET" + "_KEY='django-insecure-4x9#k2'", "django-insecure-4x9#k2"),
        ("TO" + "KEN=" + "a1b2c3d4e5f6", "a1b2c3d4e5f6"),
    ],
)
def test_only_the_value_of_an_assignment_is_removed(text: str, secret: str) -> None:
    [finding], [clean] = scan([file("settings.py", text)])
    assert secret not in clean.render() + finding.quote
    assert text.split(secret)[0] in clean.render()


def test_a_known_token_in_an_assignment_is_reported_once() -> None:
    [finding] = scan([file("deploy.sh", f"export GITHUB_TOKEN={FAKE_TOKEN}")])[0]
    assert "GitHub token" in finding.title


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
        # Look like a known format, but are not one
        "sk-this-is-a-very-long-kebab-case-identifier-name",
        "task-a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6",
        "sk_test_" + "Ab3d" * 6,
        "AIza-short",
        "xoxo-hugs-and-kisses-to-everybody",
        # Names of secrets with values that are no secret
        'password = "changeme123"',
        'API_KEY = "<your-api-key-1>"',
        'TOKEN = "${GITHUB_TOKEN}"',
        "SECRET_KEY = '{{ secret_key_2 }}'",
        'secret = "[REMOVED: GitHub token]"',
        'password = "example-pass1"',
        'token = ""',
        'password = "short1"',
        'password: "required"',
        'MAX_TOKENS = "4096abcd"',
        'token_type = "bearer12x"',
        '"nextPageToken": "CiAKGjBpNDd2Nmp2Zml2cXRwYjBpOXA3"',
        "csrf_token = 'a1b2c3d4e5f6'",
        'if token == "abc123def":',
        "password = get_password(user_1)",
        'api_key = os.getenv("API_KEY", "fallback")',
        "PASSWORD=${DB_PASSWORD_1}",
        "DB_PASSWORD=",
        '<input type="password" name="password1">',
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
