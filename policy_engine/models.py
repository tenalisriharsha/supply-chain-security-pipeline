"""Data models shared across the policy engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

SEVERITY_ORDER = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Package URL types for OS package managers (deb, apk, rpm and Arch's alpm).
OS_PACKAGE_PURL_PREFIXES = ("pkg:deb/", "pkg:apk/", "pkg:rpm/", "pkg:alpm/")


def severity_rank(severity: str) -> int:
    """Return the ordinal rank of a severity, unknown severities rank lowest."""
    normalized = (severity or "UNKNOWN").upper()
    try:
        return SEVERITY_ORDER.index(normalized)
    except ValueError:
        return 0


@dataclass
class Vulnerability:
    id: str
    package: str
    severity: str
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None


@dataclass
class SbomComponent:
    name: str
    version: Optional[str] = None
    licenses: List[str] = field(default_factory=list)
    purl: Optional[str] = None

    @property
    def is_os_package(self) -> bool:
        """True for a package installed by the operating system's package
        manager (Debian, Alpine, RPM-based), judged by the purl type. A
        component with no purl is never treated as an OS package."""
        if not self.purl:
            return False
        return self.purl.lower().startswith(OS_PACKAGE_PURL_PREFIXES)


@dataclass
class SecretFinding:
    file: str
    rule_id: str
    line: Optional[int] = None
    description: Optional[str] = None


@dataclass
class PolicyConfig:
    max_severity: str = "HIGH"
    fail_on_secrets: bool = True
    denied_licenses: List[str] = field(default_factory=list)
    exempt_os_package_licenses: bool = False
    ignore_cves: List[str] = field(default_factory=list)


@dataclass
class PolicyViolation:
    category: str
    message: str
    severity: Optional[str] = None


@dataclass
class PolicyResult:
    violations: List[PolicyViolation] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.violations
