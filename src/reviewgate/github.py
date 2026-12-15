"""Publishes a review on a pull request: one summary that is updated, and one comment per finding."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import httpx

from reviewgate.findings import Finding
from reviewgate.gate import Decision
from reviewgate.report import comment, summary
from reviewgate.review import Review

SUMMARY_MARK = "<!-- review-gate:summary -->"
FINDING_MARK = re.compile(r"<!-- review-gate:([0-9a-f]{16}) -->")


@dataclass
class PullRequest:
    repository: str
    number: int
    client: httpx.Client
    app: str = "github-actions[bot]"

    @classmethod
    def connect(cls, repository: str, number: int, token: str, app: str) -> PullRequest:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        client = httpx.Client(base_url="https://api.github.com", headers=headers, timeout=30)
        return cls(repository, number, client, app)

    def publish(self, review: Review, decision: Decision, head: str) -> int:
        """Returns the number of new comments. Running it again for the same change adds none."""
        me = self._login()
        self._update_summary(me, f"{SUMMARY_MARK}\n{summary(review, decision)}")
        known = {
            mark
            for old in self._pages(f"/repos/{self.repository}/pulls/{self.number}/comments")
            if old["user"]["login"] == me
            for mark in FINDING_MARK.findall(old["body"])
        }
        # GitHub takes no comments on the lines of a binary file. Such a finding is in the summary.
        new: dict[str, list[Finding]] = {}
        for f in review.findings:
            if f.fingerprint not in known and f.path not in review.binary:
                new.setdefault(f.fingerprint, []).append(f)
        if new:
            comments = [
                {
                    "path": group[0].path,
                    "line": group[0].line,
                    "side": "RIGHT",
                    # One reviewer can find two problems on a line. Both go into the comment, none is dropped.
                    "body": "\n\n---\n\n".join(map(comment, group)) + f"\n\n<!-- review-gate:{mark} -->",
                }
                for mark, group in new.items()
            ]
            # Always a comment, never an approval: approving stays with people.
            body = {"commit_id": head, "event": "COMMENT", "comments": comments}
            self._send("POST", f"/repos/{self.repository}/pulls/{self.number}/reviews", body)
        return len(new)

    def _login(self) -> str:
        """Who the token belongs to. Marks in comments of other people do not count: they could hide a finding."""
        response = self.client.get("/user")
        # The token of an app, such as that of a workflow, may not ask.
        return self.app if response.status_code == 403 else str(_checked(response)["login"])

    def _update_summary(self, me: str, body: str) -> None:
        issue = f"/repos/{self.repository}/issues"
        for old in self._pages(f"{issue}/{self.number}/comments"):
            if old["user"]["login"] == me and old["body"].startswith(SUMMARY_MARK):
                self._send("PATCH", f"{issue}/comments/{old['id']}", {"body": body})
                return
        self._send("POST", f"{issue}/{self.number}/comments", {"body": body})

    def _pages(self, path: str) -> Iterator[dict[str, Any]]:
        url: str | None = f"{path}?per_page=100"
        while url:
            response = self.client.get(url)
            yield from _checked(response)
            url = response.links.get("next", {}).get("url")

    def _send(self, method: str, path: str, body: dict[str, Any]) -> None:
        _checked(self.client.request(method, path, json=body))


def _checked(response: httpx.Response) -> Any:
    response.raise_for_status()
    return response.json()
