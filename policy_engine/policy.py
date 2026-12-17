"""Policy loading and evaluation."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Union

import yaml

from .errors import PolicyEngineError
from .models import (
    SEVERITY_ORDER,
    PolicyConfig,
    PolicyResult,
    PolicyViolation,
    SbomComponent,
    SecretFinding,
    Vulnerability,
    severity_rank,
)


def load_policy(path: Union[str, Path]) -> PolicyConfig:
    """Load a PolicyConfig from a YAML file."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except OSError as exc:
        raise PolicyEngineError(f"could not read {path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise PolicyEngineError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyEngineError(f"{path} must contain a YAML mapping, not a {type(raw).__name__}")
    max_severity = str(raw.get("max_severity", "HIGH")).upper()
    if max_severity not in SEVERITY_ORDER:
        raise PolicyEngineError(
            f"{path} has an invalid max_severity={max_severity!r}; "
            f"must be one of: {', '.join(SEVERITY_ORDER)}"
        )
    return PolicyConfig(
        max_severity=max_severity,
        fail_on_secrets=bool(raw.get("fail_on_secrets", True)),
        denied_licenses=list(raw.get("denied_licenses", [])),
        exempt_os_package_licenses=bool(raw.get("exempt_os_package_licenses", False)),
        ignore_cves=list(raw.get("ignore_cves", [])),
    )


def evaluate_vulnerabilities(
    vulnerabilities: List[Vulnerability], config: PolicyConfig
) -> List[PolicyViolation]:
    threshold = severity_rank(config.max_severity)
    violations: List[PolicyViolation] = []
    for vuln in vulnerabilities:
        if vuln.id in config.ignore_cves:
            continue
        if severity_rank(vuln.severity) >= threshold:
            violations.append(
                PolicyViolation(
                    category="vulnerability",
                    message=(
                        f"{vuln.id} in {vuln.package} is {vuln.severity} "
                        f"(exceeds max_severity={config.max_severity})"
                    ),
                    severity=vuln.severity,
                )
            )
    return violations


# Real-world SPDX identifiers for GPL/AGPL/LGPL-family licenses carry a
# "-only" or "-or-later" suffix (e.g. "GPL-3.0-only"); the bare id (e.g.
# "GPL-3.0") is deprecated in the SPDX license list and rarely appears in
# scanner output. Strip the suffix before comparing so a denylist entry of
# the bare id still matches the real-world identifiers.
_SPDX_VERSION_SUFFIX_RE = re.compile(r"-(?:ONLY|OR-LATER)$")


def evaluate_licenses(
    components: List[SbomComponent], config: PolicyConfig
) -> List[PolicyViolation]:
    denied = {license_id.upper() for license_id in config.denied_licenses}
    violations: List[PolicyViolation] = []
    if not denied:
        return violations
    for component in components:
        if config.exempt_os_package_licenses and component.is_os_package:
            continue
        for license_id in component.licenses:
            normalized = license_id.upper()
            base = _SPDX_VERSION_SUFFIX_RE.sub("", normalized)
            if normalized in denied or base in denied:
                violations.append(
                    PolicyViolation(
                        category="license",
                        message=(
                            f"{component.name}@{component.version} uses denied "
                            f"license {license_id}"
                        ),
                    )
                )
    return violations


def evaluate_secrets(
    findings: List[SecretFinding], config: PolicyConfig
) -> List[PolicyViolation]:
    violations: List[PolicyViolation] = []
    if not config.fail_on_secrets:
        return violations
    for finding in findings:
        location = f"{finding.file}:{finding.line}" if finding.line else finding.file
        violations.append(
            PolicyViolation(
                category="secret",
                message=f"potential secret ({finding.rule_id}) found in {location}",
            )
        )
    return violations


def evaluate(
    vulnerabilities: List[Vulnerability],
    components: List[SbomComponent],
    secrets: List[SecretFinding],
    config: PolicyConfig,
) -> PolicyResult:
    violations: List[PolicyViolation] = []
    violations.extend(evaluate_vulnerabilities(vulnerabilities, config))
    violations.extend(evaluate_licenses(components, config))
    violations.extend(evaluate_secrets(secrets, config))
    return PolicyResult(violations=violations)
