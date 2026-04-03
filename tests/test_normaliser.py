"""Tests for the threat normaliser — deduplication and merging logic."""

import pytest
from datetime import datetime

from src.threat_intel import RawThreat, NormalisedThreat


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_raw_threat(
    source: str = "osv",
    threat_id: str = "CVE-2026-12345",
    title: str = "Remote code execution in example-lib",
    severity: str = "critical",
    category: str = "vulnerability",
    ecosystem: str = "pypi",
    packages: list[str] | None = None,
) -> RawThreat:
    return RawThreat(
        source=source,
        threat_id=threat_id,
        title=title,
        description=f"A {severity} {category} was found in {ecosystem} packages.",
        severity=severity,
        published=datetime(2026, 3, 15, 10, 0, 0),
        updated=datetime(2026, 3, 16, 8, 0, 0),
        category=category,
        affected_ecosystem=ecosystem,
        affected_packages=packages or ["example-lib"],
        affected_versions="<2.1.0",
        references=[f"https://nvd.nist.gov/vuln/detail/{threat_id}"],
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_dedup_by_cve():
    """Two RawThreats with the same CVE from different sources collapse to one."""
    from src.threat_intel.normaliser import normalise

    raw = [
        _make_raw_threat(source="osv", threat_id="CVE-2026-12345"),
        _make_raw_threat(source="github_advisory", threat_id="CVE-2026-12345"),
    ]
    result = normalise(raw)

    assert len(result) == 1
    assert result[0].threat_id == "CVE-2026-12345"
    assert "osv" in result[0].sources
    assert "github_advisory" in result[0].sources


def test_dedup_by_ghsa():
    """Two RawThreats with the same GHSA ID from different sources collapse to one."""
    from src.threat_intel.normaliser import normalise

    raw = [
        _make_raw_threat(source="github_advisory", threat_id="GHSA-abcd-1234-efgh"),
        _make_raw_threat(source="osv", threat_id="GHSA-abcd-1234-efgh"),
    ]
    result = normalise(raw)

    assert len(result) == 1
    assert result[0].threat_id == "GHSA-abcd-1234-efgh"
    assert len(result[0].sources) == 2


def test_no_dedup_different_threats():
    """Two threats with different IDs remain separate."""
    from src.threat_intel.normaliser import normalise

    raw = [
        _make_raw_threat(threat_id="CVE-2026-12345"),
        _make_raw_threat(threat_id="CVE-2026-99999", title="SQL injection in other-pkg"),
    ]
    result = normalise(raw)

    assert len(result) == 2
    ids = {r.threat_id for r in result}
    assert ids == {"CVE-2026-12345", "CVE-2026-99999"}


def test_severity_preserved():
    """Severity from the first source encountered is kept after dedup."""
    from src.threat_intel.normaliser import normalise

    raw = [
        _make_raw_threat(source="osv", threat_id="CVE-2026-55555", severity="high"),
        _make_raw_threat(source="nvd", threat_id="CVE-2026-55555", severity="critical"),
    ]
    result = normalise(raw)

    assert len(result) == 1
    assert result[0].severity == "high"


def test_sources_merged():
    """All contributing source names appear in the merged record."""
    from src.threat_intel.normaliser import normalise

    raw = [
        _make_raw_threat(source="osv", threat_id="CVE-2026-77777"),
        _make_raw_threat(source="github_advisory", threat_id="CVE-2026-77777"),
        _make_raw_threat(source="nvd", threat_id="CVE-2026-77777"),
    ]
    result = normalise(raw)

    assert len(result) == 1
    assert set(result[0].sources) == {"osv", "github_advisory", "nvd"}
