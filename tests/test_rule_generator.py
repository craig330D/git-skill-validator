"""Tests for the rule generator — rule creation, caps, expiry, and ID format."""

import re
import pytest
from datetime import datetime, timedelta

from src.threat_intel import NormalisedThreat, AffectedPackage


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_threat(
    threat_id: str = "CVE-2026-12345",
    category: str = "vulnerability",
    severity: str = "critical",
    ecosystem: str = "pypi",
    packages: list[AffectedPackage] | None = None,
    rule_generatable: bool = True,
    rule_hint: str = "",
) -> NormalisedThreat:
    return NormalisedThreat(
        threat_id=threat_id,
        aliases=[],
        title=f"Test threat {threat_id}",
        description="A test threat for rule generation.",
        severity=severity,
        category=category,
        affected_ecosystem=ecosystem,
        affected_packages=packages or [
            AffectedPackage(
                name="example-lib",
                ecosystem=ecosystem,
                versions="<2.1.0",
                fixed_version="2.1.0",
            )
        ],
        attack_vector="dependency",
        detection_type="package_match",
        published=datetime(2026, 3, 15, 10, 0, 0),
        sources=["osv", "nvd"],
        references=["https://nvd.nist.gov/vuln/detail/CVE-2026-12345"],
        rule_generatable=rule_generatable,
        rule_hint=rule_hint,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_malware_package_rule():
    """Malware-category threat generates a package_match rule."""
    from src.threat_intel.rule_generator import generate_rules

    threat = _make_threat(
        threat_id="MAL-2026-001",
        category="malware",
        rule_hint="package_match",
    )
    rules = generate_rules([threat])

    assert len(rules) >= 1
    rule = rules[0]
    assert rule["type"] == "package_match"
    assert rule["threat_id"] == "MAL-2026-001"


def test_cve_rule():
    """Vulnerability threat generates a cve rule."""
    from src.threat_intel.rule_generator import generate_rules

    threat = _make_threat(
        threat_id="CVE-2026-44444",
        category="vulnerability",
        rule_hint="cve",
    )
    rules = generate_rules([threat])

    assert len(rules) >= 1
    assert any(r["type"] == "cve" for r in rules)


def test_max_rules_per_day():
    """Rule generation respects the daily cap."""
    from src.threat_intel.rule_generator import generate_rules, MAX_RULES_PER_DAY

    threats = [
        _make_threat(threat_id=f"CVE-2026-{10000 + i}", rule_hint="cve")
        for i in range(MAX_RULES_PER_DAY + 20)
    ]
    rules = generate_rules(threats)

    assert len(rules) <= MAX_RULES_PER_DAY


def test_rule_expiry_set():
    """Generated rules have expires_at set ~90 days in the future."""
    from src.threat_intel.rule_generator import generate_rules

    threat = _make_threat(rule_hint="cve")
    rules = generate_rules([threat])

    assert len(rules) >= 1
    expires = rules[0]["expires_at"]
    # Should be roughly 90 days from now (allow 1-day tolerance)
    delta = expires - datetime.utcnow()
    assert timedelta(days=88) < delta < timedelta(days=92)


def test_rule_id_format():
    """Rule IDs follow AUTO-{type}-{date}-{seq} pattern."""
    from src.threat_intel.rule_generator import generate_rules

    threat = _make_threat(rule_hint="cve")
    rules = generate_rules([threat])

    assert len(rules) >= 1
    rule_id = rules[0]["id"]
    # e.g. AUTO-cve-20260315-001
    assert re.match(r"^AUTO-\w+-\d{8}-\d{3}$", rule_id), f"Bad rule ID format: {rule_id}"
