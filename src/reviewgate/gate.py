"""Decides whether a change may be merged. Plain rules: a model has no say in the decision itself."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from reviewgate.config import Config
from reviewgate.findings import RANK, Finding, Status
from reviewgate.review import Review


class Outcome(StrEnum):
    PASSED = "passed"
    BLOCKED = "blocked"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    may_merge: bool
    blocking: list[Finding]


def decide(review: Review, config: Config) -> Decision:
    # An unchecked finding blocks too. Otherwise a failing second opinion would open the gate.
    blocking = [
        finding
        for finding in review.findings
        if finding.status == Status.CERTAIN or RANK[finding.severity] >= RANK[config.block_at]
    ]
    if blocking:
        return Decision(Outcome.BLOCKED, False, blocking)
    if review.problems:
        # "warn" is for reviewers that could not run. A file that is binary or too large for them is a property of the
        # change, not of the setup, so a person has to look at it and, if it is fine, add it to `ignore`.
        return Decision(Outcome.INCOMPLETE, config.on_incomplete == "warn" and not review.unread, [])
    return Decision(Outcome.PASSED, True, [])
