"""
Shared data structures for MASTG checks.
"""

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass
class Finding:
    """A single result produced by a check."""
    check_id: str            # e.g. "MASTG-STORAGE-01"
    title: str                # short human title
    severity: Severity
    description: str          # what was found
    evidence: list = field(default_factory=list)   # concrete data points (strings, permissions...)
    recommendation: str = ""


@dataclass
class CheckResult:
    """Aggregated output of a single check module."""
    name: str
    findings: list = field(default_factory=list)
    error: str = None   # set if the check module raised an exception

    def add(self, finding: Finding):
        self.findings.append(finding)

    @property
    def passed(self) -> bool:
        return len(self.findings) == 0 and self.error is None
