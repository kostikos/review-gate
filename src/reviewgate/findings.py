from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel

Severity = Literal["critical", "high", "medium", "low"]
RANK: dict[Severity, int] = {"critical": 3, "high": 2, "medium": 1, "low": 0}


class Status(StrEnum):
    CERTAIN = "certain"  # found by a rule, not by a model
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
        """Stays the same when lines above are added, so a finding is commented on once and not after every push."""
        return hashlib.sha256(f"{self.path}\0{' '.join(self.quote.split())}".encode()).hexdigest()[:16]
