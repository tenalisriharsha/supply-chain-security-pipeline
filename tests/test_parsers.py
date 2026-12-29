import json
from pathlib import Path

import pytest

from policy_engine.errors import PolicyEngineError
from policy_engine.parsers import (
    parse_gitleaks_findings,
    parse_syft_sbom,
    parse_trivy_results,
)

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name):
    with open(FIXTURES / name, "r", encoding="utf-8") as handle:
        return json.load(handle)


def test_parse_trivy_results_extracts_all_vulnerabilities():
    data = load_fixture("trivy-critical.json")
    vulnerabilities = parse_trivy_results(data)

    assert len(vulnerabilities) == 3
    ids = {v.id for v in vulnerabilities}
    assert ids == {"CVE-2023-4863", "CVE-2023-5678", "CVE-2021-0002"}

    critical = next(v for v in vulnerabilities if v.id == "CVE-2023-4863")
    assert critical.package == "libwebp"
    assert critical.severity == "CRITICAL"
    assert critical.fixed_version == "1.3.2"


def test_parse_trivy_results_handles_empty_results():
    assert parse_trivy_results({"Results": []}) == []
    assert parse_trivy_results({}) == []


def test_parse_trivy_results_rejects_report_without_results_key():
    """A scanner error payload like `{"error": "scan failed"}` is a JSON
    object but not a Trivy report -- a real Trivy report always carries a
    `Results` key, even when it found nothing. Silently treating it as "zero
    vulnerabilities" would let a failed scan pass policy as clean.
    """
    with pytest.raises(PolicyEngineError):
        parse_trivy_results({"error": "scan failed"})


def test_parse_syft_sbom_extracts_components_and_licenses():
    data = load_fixture("syft-sbom-clean.json")
    components = parse_syft_sbom(data)

    assert len(components) == 2
    flask = next(c for c in components if c.name == "flask")
    assert flask.version == "3.0.0"
    assert flask.licenses == ["BSD-3-Clause"]


def test_parse_syft_sbom_keeps_the_package_url():
    data = {
        "components": [
            {
                "type": "library",
                "name": "coreutils",
                "version": "9.7-3",
                "purl": "pkg:deb/debian/coreutils@9.7-3?arch=amd64",
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            },
            {"type": "library", "name": "flask", "version": "3.0.0"},
        ]
    }

    components = parse_syft_sbom(data)

    assert components[0].purl == "pkg:deb/debian/coreutils@9.7-3?arch=amd64"
    assert components[1].purl is None


def test_parse_syft_sbom_handles_missing_components():
    assert parse_syft_sbom({}) == []


def test_parse_syft_sbom_extracts_spdx_expression_licenses():
    """Syft routinely emits licenses as an SPDX expression string on a sibling
    `expression` key (`{"expression": "GPL-3.0"}`) instead of the `license`
    object form -- the parser must not silently drop these.
    """
    data = load_fixture("syft-sbom-expression-license.json")
    components = parse_syft_sbom(data)

    assert len(components) == 3

    copyleft = next(c for c in components if c.name == "copyleft-expr-lib")
    assert copyleft.licenses, "expression-form license was dropped"
    assert any("GPL-3.0" in license_id for license_id in copyleft.licenses)

    aiohttp = next(c for c in components if c.name == "aiohttp")
    assert aiohttp.licenses, "compound expression-form license was dropped"

    # The existing `license` object form must keep working unchanged.
    flask = next(c for c in components if c.name == "flask")
    assert flask.licenses == ["BSD-3-Clause"]


def test_parse_syft_sbom_rejects_report_without_components_key():
    """A scanner error payload like `{"error": "scan failed"}` is a JSON
    object but not a Syft SBOM -- a real Syft SBOM always carries a
    `components` key, even when it found nothing. Silently treating it as
    "zero components" would let a failed scan pass policy as clean.
    """
    with pytest.raises(PolicyEngineError):
        parse_syft_sbom({"error": "scan failed"})


def test_parse_gitleaks_findings_extracts_records():
    data = load_fixture("gitleaks-findings.json")
    findings = parse_gitleaks_findings(data)

    assert len(findings) == 1
    assert findings[0].file == "demo-app/config.py"
    assert findings[0].rule_id == "generic-api-key"
    assert findings[0].line == 12


def test_parse_gitleaks_findings_handles_empty_list():
    assert parse_gitleaks_findings([]) == []
