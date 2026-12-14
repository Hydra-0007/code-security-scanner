"""Data structures shared by the scanners, the database and the report."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Finding categories shown in the dashboard and the report.
SECURITY = "Security"
SECRET = "Secret"
DEPENDENCY = "Dependency"
BAD_PRACTICE = "Bad practice"
CATEGORIES = (SECURITY, SECRET, DEPENDENCY, BAD_PRACTICE)


def lower_severity(severity: str, steps: int = 1) -> str:
    rank = min(SEVERITY_RANK.get(severity, 2) + steps, len(SEVERITIES) - 1)
    return SEVERITIES[rank]


@dataclass
class Finding:
    tool: str
    rule_id: str
    title: str
    message: str
    severity: str
    category: str
    file: str = ""
    line: int = 0
    end_line: int = 0
    cwe: str = ""
    owasp: str = ""
    confidence: str = ""
    fix: str = ""
    snippet: str = ""
    snippet_start: int = 0
    references: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 2)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ToolRun:
    name: str
    label: str
    status: str = "pending"  # pending, running, done, skipped, failed
    message: str = ""
    version: str = ""
    findings: int = 0
    seconds: float = 0.0


class ToolSkipped(Exception):
    """The scanner has nothing to do for this project (for example, no Python files)."""


class ToolFailed(Exception):
    """The scanner could not run or its output could not be read."""
