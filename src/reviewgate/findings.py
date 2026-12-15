from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel

Severity = Literal["critical", "high", "medium", "low"]
RANK: dict[Severity, int] = {"critical": 3, "high": 2, "medium": 1, "low": 0}


class Status(StrEnum):
    CERTAIN = "certain"  # found by a rule, not by a model
    PROBABLE = "probable"  # found by a rule that guesses, in a place where a guess may be wrong; its severity decides
    CONFIRMED = "confirmed"  # the second opinion agrees
    UNCHECKED = "unchecked"  # the second opinion said nothing about it


class Finding(BaseModel):
    path: str
    line: int
    severity: Severity
    reviewer: str
    title: str
    explanation: str
    suggestion: str = ""
    quote: str = ""
    status: Status = Status.UNCHECKED

    @property
    def fingerprint(self) -> str:
        """Stays the same when lines above are added, so a finding is commented on once and not after every push.

        It names the line and the reviewer, so that a security finding is not lost behind a correctness finding on the
        same line. The title of a model finding is left out: the model words it differently in every run, and each
        push would repeat the comment. The title of a rule finding never changes, and it names the kind of credential.
        """
        title = self.title if self.status in (Status.CERTAIN, Status.PROBABLE) else ""
        text = "\0".join([self.path, " ".join(self.quote.split()), self.reviewer, title])
        return hashlib.sha256(text.encode()).hexdigest()[:16]
