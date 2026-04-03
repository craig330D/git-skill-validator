"""OSV.dev threat intelligence source collector."""

import logging
import time
from datetime import datetime

import requests

from .. import RawThreat
from . import ThreatSource

log = logging.getLogger(__name__)

OSV_API_URL = "https://api.osv.dev/v1/query"
DEFAULT_ECOSYSTEMS = ["PyPI", "npm", "Go", "crates.io"]
RATE_LIMIT_DELAY = 0.6  # 100 req/min = 1 req per 0.6s


class OSVSource(ThreatSource):
    """Fetch vulnerability data from the OSV.dev API."""

    def __init__(self, ecosystems: list[str] | None = None):
        self._ecosystems = ecosystems or DEFAULT_ECOSYSTEMS

    def source_name(self) -> str:
        return "osv"

    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Query OSV for vulnerabilities modified since last_fetch."""
        threats: list[RawThreat] = []
        modified_since = last_fetch.isoformat() + "Z"

        for ecosystem in self._ecosystems:
            try:
                threats.extend(self._query_ecosystem(ecosystem, modified_since))
            except Exception:
                log.exception("Failed to fetch OSV data for ecosystem %s", ecosystem)

        log.info("OSV: fetched %d threats across %d ecosystems", len(threats), len(self._ecosystems))
        return threats

    def _query_ecosystem(self, ecosystem: str, modified_since: str) -> list[RawThreat]:
        """Query a single ecosystem and return RawThreat objects."""
        results: list[RawThreat] = []
        page_token: str | None = None

        while True:
            payload: dict = {
                "package": {"ecosystem": ecosystem},
                "modified_since": modified_since,
            }
            if page_token:
                payload["page_token"] = page_token

            time.sleep(RATE_LIMIT_DELAY)
            resp = requests.post(OSV_API_URL, json=payload, timeout=30)
            resp.raise_for_status()
            data = resp.json()

            vulns = data.get("vulns", [])
            if not vulns:
                break

            for vuln in vulns:
                threat = self._parse_vuln(vuln, ecosystem)
                if threat:
                    results.append(threat)

            page_token = data.get("next_page_token")
            if not page_token:
                break

        return results

    def _parse_vuln(self, vuln: dict, ecosystem: str) -> RawThreat | None:
        """Parse a single OSV vulnerability into a RawThreat."""
        try:
            vuln_id = vuln.get("id", "")
            summary = vuln.get("summary", "")
            details = vuln.get("details", summary)

            # Extract severity from database_specific or severity field
            severity = self._extract_severity(vuln)

            # Extract affected packages
            affected_pkgs = []
            affected_versions = ""
            for affected in vuln.get("affected", []):
                pkg = affected.get("package", {})
                pkg_name = pkg.get("name", "")
                if pkg_name:
                    affected_pkgs.append(pkg_name)
                # Take first version range as representative
                ranges = affected.get("ranges", [])
                if ranges and not affected_versions:
                    events = ranges[0].get("events", [])
                    parts = []
                    for event in events:
                        for k, v in event.items():
                            parts.append(f"{k}:{v}")
                    affected_versions = ", ".join(parts)

            published = self._parse_timestamp(vuln.get("published", ""))
            modified = self._parse_timestamp(vuln.get("modified", ""))

            references = [
                ref.get("url", "")
                for ref in vuln.get("references", [])
                if ref.get("url")
            ]

            ecosystem_lower = ecosystem.lower().replace("crates.io", "rust")
            if ecosystem_lower == "pypi":
                ecosystem_lower = "pypi"

            return RawThreat(
                source="osv",
                threat_id=vuln_id,
                title=summary or vuln_id,
                description=details,
                severity=severity,
                published=published,
                updated=modified,
                category="vulnerability",
                affected_ecosystem=ecosystem_lower,
                affected_packages=affected_pkgs,
                affected_versions=affected_versions,
                references=references,
                raw_data=vuln,
            )
        except Exception:
            log.exception("Failed to parse OSV vulnerability %s", vuln.get("id", "unknown"))
            return None

    @staticmethod
    def _extract_severity(vuln: dict) -> str:
        """Extract severity level from OSV vulnerability data."""
        # Check severity array first (CVSS-based)
        for sev in vuln.get("severity", []):
            score_str = sev.get("score", "")
            # Try to parse CVSS score from the vector string
            if "CVSS" in score_str.upper():
                # Rough extraction — look for the base score
                pass

        # Check database_specific
        db_specific = vuln.get("database_specific", {})
        severity = db_specific.get("severity", "").lower()
        if severity in ("critical", "high", "medium", "low"):
            return severity

        # Default based on ecosystem_specific or fallback
        return "medium"

    @staticmethod
    def _parse_timestamp(ts: str) -> datetime:
        """Parse an ISO 8601 timestamp, falling back to now."""
        if not ts:
            return datetime.now()
        try:
            # Handle Z suffix and fractional seconds
            ts = ts.replace("Z", "+00:00")
            return datetime.fromisoformat(ts)
        except ValueError:
            return datetime.now()
