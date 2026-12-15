from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from reviewgate.config import Config
from reviewgate.findings import Status
from reviewgate.gate import decide
from reviewgate.github import SUMMARY_MARK, PullRequest
from reviewgate.review import Review
from tests.conftest import finding

HEAD = "a" * 40


class GitHub:
    """A small GitHub that remembers comments and returns them in pages of one."""

    def __init__(self, login: str | None = "reviewer", bot: str = "github-actions[bot]") -> None:
        self.login = login
        self.bot = bot
        self.summaries: list[dict[str, Any]] = []
        self.comments: list[dict[str, Any]] = []
        self.reviews: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/user":
            return httpx.Response(200, json={"login": self.login}) if self.login else httpx.Response(403, json={})
        author = {"login": self.login or self.bot}
        if request.method == "GET":
            return self._page(request, self.comments if "/pulls/" in path else self.summaries)
        body = json.loads(request.content)
        if request.method == "PATCH":
            next(c for c in self.summaries if c["id"] == int(path.rsplit("/", 1)[1]))["body"] = body["body"]
        elif path.endswith("/reviews"):
            self.reviews.append(body)
            self.comments += [{"user": author, "body": comment["body"]} for comment in body["comments"]]
        else:
            self.summaries.append({"id": len(self.summaries) + 1, "user": author, "body": body["body"]})
        return httpx.Response(200, json={})

    @staticmethod
    def _page(request: httpx.Request, items: list[dict[str, Any]]) -> httpx.Response:
        number = int(request.url.params.get("page", "1"))
        more = {"Link": f'<{request.url.copy_merge_params({"page": number + 1})}>; rel="next"'}
        return httpx.Response(200, json=items[number - 1 : number], headers=more if number < len(items) else {})


def publish(github: GitHub, *findings: Any, binary: tuple[str, ...] = ()) -> int:
    client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(github))
    review = Review(findings=list(findings), binary=list(binary))
    return PullRequest("me/shop", 7, client).publish(review, decide(review, Config()), HEAD)


def test_findings_become_comments_on_their_lines() -> None:
    github = GitHub()
    assert publish(github, finding(line=12), finding(path="b.py")) == 2
    [review] = github.reviews
    assert (review["event"], review["commit_id"]) == ("COMMENT", HEAD)
    assert [(c["path"], c["line"], c["side"]) for c in review["comments"]] == [
        ("app.py", 12, "RIGHT"),
        ("b.py", 1, "RIGHT"),
    ]


def test_the_next_push_repeats_nothing() -> None:
    github = GitHub()
    publish(github, finding(), finding(path="b.py"))
    assert publish(github, finding(line=30), finding(path="b.py"), finding(path="c.py")) == 1
    assert publish(github) == 0
    assert len(github.reviews) == 2
    [summary] = github.summaries
    assert "No findings" in summary["body"]


def test_marks_of_other_people_do_not_hide_a_finding() -> None:
    github = GitHub()
    mark = f"<!-- review-gate:{finding().fingerprint} -->"
    github.comments.append({"user": {"login": "author"}, "body": mark})
    github.summaries.append({"id": 1, "user": {"login": "author"}, "body": SUMMARY_MARK})
    assert publish(github, finding()) == 1
    assert github.summaries[0]["body"] == SUMMARY_MARK
    assert len(github.summaries) == 2


def test_the_token_of_a_workflow_acts_as_the_bot() -> None:
    github = GitHub(login=None)
    publish(github, finding())
    assert publish(github, finding()) == 0


def test_the_token_of_another_app_finds_its_comments() -> None:
    github = GitHub(login=None, bot="reviews[bot]")
    for expected in (1, 0):
        client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(github))
        review = Review(findings=[finding()])
        pull = PullRequest("me/shop", 7, client, "reviews[bot]")
        assert pull.publish(review, decide(review, Config()), HEAD) == expected
    assert len(github.summaries) == 1


@pytest.mark.parametrize("refused", ["/repos/me/shop/issues/7/comments", "/repos/me/shop/pulls/7/reviews"])
def test_a_refused_comment_is_an_error(refused: str) -> None:
    github = GitHub()

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == refused:
            return httpx.Response(422, json={})
        return github(request)

    client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(answer))
    review = Review(findings=[finding()])
    with pytest.raises(httpx.HTTPStatusError):
        PullRequest("me/shop", 7, client).publish(review, decide(review, Config()), HEAD)


def test_errors_are_not_swallowed() -> None:
    client = httpx.Client(
        base_url="https://api.example", transport=httpx.MockTransport(lambda _: httpx.Response(500, json={}))
    )
    with pytest.raises(httpx.HTTPStatusError):
        PullRequest("me/shop", 7, client).publish(Review(), decide(Review(), Config()), HEAD)


def test_connect() -> None:
    pull = PullRequest.connect("me/shop", 7, "some-token", "reviews[bot]")
    assert pull.client.headers["authorization"] == "Bearer some-token"
    assert pull.app == "reviews[bot]"


def test_no_line_comments_on_a_binary_file() -> None:
    github = GitHub()
    assert publish(github, finding(path="a.js"), finding(path="b.py"), binary=("a.js",)) == 1
    assert [c["path"] for c in github.reviews[0]["comments"]] == ["b.py"]


def test_findings_of_two_reviewers_on_one_line_are_both_commented() -> None:
    github = GitHub()
    publish(github, finding(title="Off by one"))
    assert publish(github, finding(title="Off by one"), finding(title="Shell injection", reviewer="security")) == 1
    assert "Shell injection" in github.comments[-1]["body"]


def test_two_findings_of_one_reviewer_on_one_line_share_a_comment() -> None:
    github = GitHub()
    assert publish(github, finding(title="Off by one"), finding(title="Leaks a file")) == 1
    [comment] = github.comments
    assert "Off by one" in comment["body"]
    assert "Leaks a file" in comment["body"]


def test_a_rewording_of_the_model_repeats_no_comment() -> None:
    github = GitHub()
    publish(github, finding(title="It breaks"))
    assert publish(github, finding(title="It crashes")) == 0


def test_two_credentials_on_one_line_are_both_commented() -> None:
    github = GitHub()
    certain = {"reviewer": "secrets", "status": Status.CERTAIN}
    publish(github, finding(title="credential (GitHub token)", **certain))
    assert publish(github, finding(title="credential (Stripe key)", **certain)) == 1
