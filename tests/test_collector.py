"""Tests for the threat collector — error handling and aggregation."""

import pytest
from datetime import datetime
from unittest.mock import MagicMock, patch

from src.threat_intel import RawThreat
from src.threat_intel.sources import ThreatSource


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_raw(source: str, threat_id: str) -> RawThreat:
    return RawThreat(
        source=source,
        threat_id=threat_id,
        title=f"Threat {threat_id}",
        description="Test threat.",
        severity="high",
        published=datetime(2026, 3, 15, 10, 0, 0),
        updated=datetime(2026, 3, 16, 8, 0, 0),
        category="vulnerability",
        affected_ecosystem="pypi",
        affected_packages=["example-pkg"],
    )


def _mock_source(name: str, threats: list[RawThreat] | None = None, error: bool = False) -> MagicMock:
    """Create a mock ThreatSource."""
    src = MagicMock(spec=ThreatSource)
    src.source_name.return_value = name
    if error:
        src.fetch_since.side_effect = RuntimeError(f"{name} source unavailable")
    else:
        src.fetch_since.return_value = threats or []
    return src


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_collector_handles_source_error():
    """One source throwing an exception does not prevent other sources from collecting."""
    from src.threat_intel.collector import collect_from_sources

    good_threats = [_make_raw("osv", "CVE-2026-11111")]
    sources = [
        _mock_source("osv", threats=good_threats),
        _mock_source("nvd", error=True),
    ]

    result = collect_from_sources(sources, since=datetime(2026, 3, 1))

    # Should still get the results from the working source
    assert len(result) == 1
    assert result[0].threat_id == "CVE-2026-11111"


def test_collector_aggregates_results():
    """Results from multiple sources are combined into a single list."""
    from src.threat_intel.collector import collect_from_sources

    osv_threats = [_make_raw("osv", "CVE-2026-22222")]
    nvd_threats = [
        _make_raw("nvd", "CVE-2026-33333"),
        _make_raw("nvd", "CVE-2026-44444"),
    ]
    sources = [
        _mock_source("osv", threats=osv_threats),
        _mock_source("nvd", threats=nvd_threats),
    ]

    result = collect_from_sources(sources, since=datetime(2026, 3, 1))

    assert len(result) == 3
    ids = {r.threat_id for r in result}
    assert ids == {"CVE-2026-22222", "CVE-2026-33333", "CVE-2026-44444"}
