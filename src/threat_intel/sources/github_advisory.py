"""GitHub Security Advisories threat intelligence source collector."""

import logging
import time
from datetime import datetime

import requests

from .. import RawThreat
from . import ThreatSource

log = logging.getLogger(__name__)

GITHUB_API_URL = "https://api.github.com/advisories"
DEFAULT_ECOSYSTEMS = ["pip", "npm", "go", "rust"]
DEFAULT_SEVERITIES = ["critical", "high", "medium"]
RATE_LIMIT_DELAY = 1.0  # Conservative rate limiting for GitHub API


class GitHubAdvisorySource(ThreatSource):
    """Fetch security advisories from the GitHub Advisory Database via REST API."""

    def __init__(
        self,
        github_pat: str = "",
        ecosystems: list[str] | None = None,
        severities: list[str] | None = None,
    ):
        self._pat = github_pat
        self._ecosystems = ecosystems or DEFAULT_ECOSYSTEMS
        self._severities = severities or DEFAULT_SEVERITIES

    def source_name(self) -> str:
        return "github_advisory"

    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Fetch advisories updated since last_fetch."""
        threats: list[RawThreat] = []
        updated_since = last_fetch.strftime("%Y-%m-%dT%H:%M:%SZ")

        for ecosystem in self._ecosystems:
            for severity in self._severities:
                try:
                    results = self._fetch_page(ecosystem, severity, updated_since)
                    threats.extend(results)
                except Exception:
                    log.exception(
                        "Failed to fetch GitHub advisories for %s/%s",
                        ecosystem,
                        severity,
                    )

        log.info("GitHub Advisory: fetched %d threats", len(threats))
        return threats

    def _fetch_page(
        self, ecosystem: str, severity: str, updated_since: str
    ) -> list[RawThreat]:
        """Fetch a single page of advisories with filters."""
        results: list[RawThreat] = []
        page = 1
        per_page = 100

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._pat:
            headers["Authorization"] = f"Bearer {self._pat}"

        while True:
            params = {
                "type": "reviewed",
                "ecosystem": ecosystem,
                "severity": severity,
                "updated": f">={updated_since}",
                "per_page": per_page,
                "page": page,
            }

            time.sleep(RATE_LIMIT_DELAY)
            resp = requests.get(
                GITHUB_API_URL, headers=headers, params=params, timeout=30
            )

            if resp.status_code == 403:
                log.warning("GitHub API rate limited, stopping pagination")
                break
            resp.raise_for_status()

            advisories = resp.json()
            if not advisories:
                break

            for adv in advisories:
                threat = self._parse_advisory(adv, ecosystem)
                if threat:
                    results.append(threat)

            # Stop if we got fewer than a full page
            if len(advisories) < per_page:
                break
            page += 1

        return results

    def _parse_advisory(self, adv: dict, ecosystem: str) -> RawThreat | None:
        """Parse a single GitHub advisory into a RawThreat."""
        try:
            ghsa_id = adv.get("ghsa_id", "")
            cve_id = adv.get("cve_id", "")
            threat_id = ghsa_id or cve_id

            summary = adv.get("summary", "")
            description = adv.get("description", summary)
            severity = adv.get("severity", "medium").lower()

            # Extract affected packages
            affected_pkgs = []
            affected_versions = ""
            for vuln in adv.get("vulnerabilities", []):
                pkg = vuln.get("package", {})
                pkg_name = pkg.get("name", "")
                if pkg_name:
                    affected_pkgs.append(pkg_name)
                vr = vuln.get("vulnerable_version_range", "")
                if vr and not affected_versions:
                    affected_versions = vr

            published = self._parse_timestamp(adv.get("published_at", ""))
            updated = self._parse_timestamp(adv.get("updated_at", ""))

            references = [
                ref.get("url", "")
                for ref in adv.get("references", [])
                if ref.get("url")
            ]
            html_url = adv.get("html_url", "")
            if html_url:
                references.insert(0, html_url)

            # Map GitHub ecosystem names to our standard
            eco_map = {"pip": "pypi", "npm": "npm", "go": "go", "rust": "rust"}
            normalised_eco = eco_map.get(ecosystem, ecosystem)

            return RawThreat(
                source="github_advisory",
                threat_id=threat_id,
                title=summary or threat_id,
                description=description,
                severity=severity,
                published=published,
                updated=updated,
                category="vulnerability",
                affected_ecosystem=normalised_eco,
                affected_packages=affected_pkgs,
                affected_versions=affected_versions,
                references=references,
                raw_data=adv,
            )
        except Exception:
            log.exception(
                "Failed to parse GitHub advisory %s", adv.get("ghsa_id", "unknown")
            )
            return None

    @staticmethod
    def _parse_timestamp(ts: str) -> datetime:
        """Parse an ISO 8601 timestamp, falling back to now."""
        if not ts:
            return datetime.now()
        try:
            ts = ts.replace("Z", "+00:00")
            return datetime.fromisoformat(ts)
        except ValueError:
            return datetime.now()
