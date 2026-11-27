"""Core data models for SlopGuard."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Ecosystem(StrEnum):
    PYPI = "pypi"
    NPM = "npm"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    SAFE = "safe"

    @property
    def rank(self) -> int:
        return {
            Severity.SAFE: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


@dataclass(slots=True)
class PackageRef:
    name: str
    ecosystem: Ecosystem
    source: str
    spec: str = ""
    line: int | None = None


@dataclass(slots=True)
class HookFinding:
    file: str
    line: int
    category: str
    snippet: str
    weight: int


@dataclass(slots=True)
class RegistryMetadata:
    name: str
    ecosystem: Ecosystem
    exists: bool
    created_at: str | None = None
    age_days: int | None = None
    release_count: int = 0
    latest_version: str | None = None
    author: str | None = None
    repository_url: str | None = None
    has_wheel: bool = True
    weekly_downloads: int | None = None
    install_scripts: dict[str, str] = field(default_factory=dict)
    sdist_findings: list[HookFinding] = field(default_factory=list)
    fetch_error: str | None = None


@dataclass(slots=True)
class SignalHit:
    code: str
    title: str
    weight: int
    detail: str


@dataclass(slots=True)
class PackageReport:
    name: str
    ecosystem: Ecosystem
    source: str
    spec: str
    score: int
    severity: Severity
    blocked: bool
    signals: list[SignalHit] = field(default_factory=list)
    hook_findings: list[HookFinding] = field(default_factory=list)
    typosquat_target: str | None = None
    age_days: int | None = None
    weekly_downloads: int | None = None
    repository_url: str | None = None
    latest_version: str | None = None
    allowlisted: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ecosystem"] = self.ecosystem.value
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class PolicyConfig:
    fail_on: Severity = Severity.HIGH
    min_age_days: int = 30
    min_npm_weekly_downloads: int = 200
    cache_ttl_seconds: int = 21600
    inspect_sdist: bool = True
    allow_pypi: set[str] = field(default_factory=set)
    allow_npm: set[str] = field(default_factory=set)

    def is_allowlisted(self, ecosystem: Ecosystem, name: str) -> bool:
        norm = name.strip().lower()
        if ecosystem == Ecosystem.PYPI:
            return norm in self.allow_pypi
        return norm in self.allow_npm


@dataclass(slots=True)
class ScanSummary:
    target: str
    total_packages: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    safe_count: int
    blocked: bool
    fail_on: Severity
    reports: list[PackageReport] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "total_packages": self.total_packages,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "safe_count": self.safe_count,
            "blocked": self.blocked,
            "fail_on": self.fail_on.value,
            "reports": [r.to_dict() for r in self.reports],
        }
