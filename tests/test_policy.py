from pathlib import Path

import pytest

from policy_engine.errors import PolicyEngineError
from policy_engine.models import (
    PolicyConfig,
    SbomComponent,
    SecretFinding,
    Vulnerability,
)
from policy_engine.policy import (
    evaluate,
    evaluate_licenses,
    evaluate_secrets,
    evaluate_vulnerabilities,
    load_policy,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_load_policy_reads_fields():
    config = load_policy(FIXTURES / "policy-default.yaml")

    assert config.max_severity == "HIGH"
    assert config.fail_on_secrets is True
    assert "GPL-3.0" in config.denied_licenses


def test_load_policy_defaults_when_file_is_sparse(tmp_path):
    sparse = tmp_path / "sparse.yaml"
    sparse.write_text("max_severity: CRITICAL\n")

    config = load_policy(sparse)

    assert config.max_severity == "CRITICAL"
    assert config.fail_on_secrets is True
    assert config.denied_licenses == []


def test_load_policy_rejects_typo_in_max_severity(tmp_path):
    """policy.yaml documents max_severity as one of UNKNOWN/LOW/MEDIUM/HIGH/
    CRITICAL. A typo like "HIGHH" must be rejected as a config error, not
    silently treated as the lowest severity (which would turn the threshold
    into "flag everything").
    """
    typo = tmp_path / "typo.yaml"
    typo.write_text("max_severity: HIGHH\n")

    with pytest.raises(PolicyEngineError) as excinfo:
        load_policy(typo)

    assert "HIGHH" in str(excinfo.value)


def test_evaluate_vulnerabilities_flags_at_or_above_threshold():
    config = PolicyConfig(max_severity="HIGH")
    vulnerabilities = [
        Vulnerability(id="CVE-1", package="a", severity="CRITICAL"),
        Vulnerability(id="CVE-2", package="b", severity="HIGH"),
        Vulnerability(id="CVE-3", package="c", severity="MEDIUM"),
    ]

    violations = evaluate_vulnerabilities(vulnerabilities, config)

    assert {v.message.split()[0] for v in violations} == {"CVE-1", "CVE-2"}


def test_evaluate_vulnerabilities_respects_ignore_list():
    config = PolicyConfig(max_severity="HIGH", ignore_cves=["CVE-1"])
    vulnerabilities = [Vulnerability(id="CVE-1", package="a", severity="CRITICAL")]

    assert evaluate_vulnerabilities(vulnerabilities, config) == []


def test_evaluate_licenses_flags_denied_license():
    config = PolicyConfig(denied_licenses=["GPL-3.0"])
    components = [
        SbomComponent(name="ok-lib", version="1.0", licenses=["MIT"]),
        SbomComponent(name="bad-lib", version="2.0", licenses=["GPL-3.0"]),
    ]

    violations = evaluate_licenses(components, config)

    assert len(violations) == 1
    assert "bad-lib" in violations[0].message


def test_evaluate_licenses_noop_when_denylist_empty():
    config = PolicyConfig(denied_licenses=[])
    components = [SbomComponent(name="bad-lib", licenses=["GPL-3.0"])]

    assert evaluate_licenses(components, config) == []


def test_evaluate_licenses_flags_real_world_spdx_gpl_suffixes():
    """Real-world scanners (e.g. Syft) report GPL/AGPL licenses using the
    current SPDX identifiers, which carry a "-only" or "-or-later" suffix
    (the bare "GPL-3.0" id is deprecated in the SPDX license list and almost
    never appears in actual SBOM output). A denylist entry of "GPL-3.0" must
    still catch these real identifiers, not just the deprecated bare form.
    """
    config = PolicyConfig(denied_licenses=["GPL-3.0", "AGPL-3.0"])
    components = [
        SbomComponent(name="bash", version="5.2.15", licenses=["GPL-3.0-only"]),
        SbomComponent(name="coreutils", version="9.4", licenses=["GPL-3.0-or-later"]),
        SbomComponent(name="some-agpl-lib", version="1.0", licenses=["AGPL-3.0-or-later"]),
        SbomComponent(name="ok-lib", version="1.0", licenses=["MIT"]),
    ]

    violations = evaluate_licenses(components, config)

    flagged_names = {v.message.split("@")[0] for v in violations}
    assert flagged_names == {"bash", "coreutils", "some-agpl-lib"}


def test_evaluate_licenses_does_not_cross_match_unrelated_license_versions():
    """Suffix-aware matching must not become so loose that it conflates
    different SPDX license families/versions. GPL-2.0-only and LGPL-3.0-only
    are different licenses from GPL-3.0 and must not be flagged by a
    "GPL-3.0" denylist entry.
    """
    config = PolicyConfig(denied_licenses=["GPL-3.0"])
    components = [
        SbomComponent(name="old-gpl-lib", version="1.0", licenses=["GPL-2.0-only"]),
        SbomComponent(name="lesser-gpl-lib", version="1.0", licenses=["LGPL-3.0-only"]),
    ]

    assert evaluate_licenses(components, config) == []


def test_evaluate_licenses_can_exempt_os_packages_but_still_flags_app_dependencies():
    """The base image's OS packages (Debian coreutils, bash and so on) are
    GPL-3.0 by nature and cannot be replaced by the project, so the policy can
    exempt them. The exemption is by package ecosystem (the purl type), so a
    GPL-3.0 Python dependency the project chose is still flagged.
    """
    config = PolicyConfig(denied_licenses=["GPL-3.0"], exempt_os_package_licenses=True)
    components = [
        SbomComponent(
            name="coreutils", version="9.7-3", licenses=["GPL-3.0-or-later"],
            purl="pkg:deb/debian/coreutils@9.7-3?arch=amd64&distro=debian-13",
        ),
        SbomComponent(
            name="musl-utils", version="1.2.5", licenses=["GPL-3.0-only"],
            purl="pkg:apk/alpine/musl-utils@1.2.5?arch=x86_64",
        ),
        SbomComponent(
            name="copyleft-lib", version="9.9.9", licenses=["GPL-3.0-only"],
            purl="pkg:pypi/copyleft-lib@9.9.9",
        ),
        SbomComponent(name="no-purl-lib", version="1.0", licenses=["GPL-3.0"]),
    ]

    violations = evaluate_licenses(components, config)

    assert sorted(v.message.split("@")[0] for v in violations) == ["copyleft-lib", "no-purl-lib"]


def test_evaluate_licenses_flags_os_packages_unless_exempted():
    """Without the exemption an OS package is judged like any other component,
    so existing policies keep their behaviour."""
    components = [
        SbomComponent(
            name="coreutils", version="9.7-3", licenses=["GPL-3.0-or-later"],
            purl="pkg:deb/debian/coreutils@9.7-3",
        )
    ]

    assert len(evaluate_licenses(components, PolicyConfig(denied_licenses=["GPL-3.0"]))) == 1


def test_load_policy_reads_os_package_exemption(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text("denied_licenses: [GPL-3.0]\nexempt_os_package_licenses: true\n")

    assert load_policy(policy).exempt_os_package_licenses is True
    assert load_policy(FIXTURES / "policy-default.yaml").exempt_os_package_licenses is False


def test_evaluate_secrets_flags_each_finding_when_enabled():
    config = PolicyConfig(fail_on_secrets=True)
    findings = [SecretFinding(file="a.py", rule_id="aws-key", line=3)]

    violations = evaluate_secrets(findings, config)

    assert len(violations) == 1
    assert "a.py:3" in violations[0].message


def test_evaluate_secrets_noop_when_disabled():
    config = PolicyConfig(fail_on_secrets=False)
    findings = [SecretFinding(file="a.py", rule_id="aws-key", line=3)]

    assert evaluate_secrets(findings, config) == []


def test_evaluate_combines_all_categories_and_fails():
    config = PolicyConfig(max_severity="HIGH", fail_on_secrets=True, denied_licenses=["GPL-3.0"])
    result = evaluate(
        vulnerabilities=[Vulnerability(id="CVE-1", package="a", severity="CRITICAL")],
        components=[SbomComponent(name="bad-lib", licenses=["GPL-3.0"])],
        secrets=[SecretFinding(file="a.py", rule_id="aws-key")],
        config=config,
    )

    assert result.passed is False
    assert len(result.violations) == 3


def test_evaluate_passes_with_clean_inputs():
    config = PolicyConfig(max_severity="HIGH", fail_on_secrets=True, denied_licenses=["GPL-3.0"])
    result = evaluate(
        vulnerabilities=[Vulnerability(id="CVE-1", package="a", severity="LOW")],
        components=[SbomComponent(name="ok-lib", licenses=["MIT"])],
        secrets=[],
        config=config,
    )

    assert result.passed is True
    assert result.violations == []
