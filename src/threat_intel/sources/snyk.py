"""Snyk vulnerability database client.

Queries the Snyk public API for vulnerability data and enriches
results with exploit maturity information.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime

import requests

from .. import RawThreat
from . import ThreatSource

log = logging.getLogger(__name__)

_SNYK_API = "https://snyk.io/api/v1"


class SnykSource(ThreatSource):
    """Fetch vulnerability data from the Snyk API."""

    def __init__(self, api_key: str = "") -> None:
        self._api_key = api_key or os.environ.get("SNYK_API_KEY", "")

    # -- ThreatSource interface -----------------------------------------------

    def source_name(self) -> str:
        return "snyk"

    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Search Snyk for vulnerabilities disclosed since *last_fetch*."""
        if not self._api_key:
            log.warning("Snyk API key not set; skipping Snyk source")
            return []

        threats: list[RawThreat] = []

        for ecosystem in ("npm", "pip", "golang"):
            try:
                results = self._query_ecosystem(ecosystem, last_fetch)
                threats.extend(results)
            except requests.RequestException as exc:
                log.error("Snyk request failed for %s: %s", ecosystem, exc)
            except (KeyError, ValueError) as exc:
                log.error("Snyk parse error for %s: %s", ecosystem, exc)

        log.info("Snyk: fetched %d vulnerabilities", len(threats))
        return threats

    # -- internal -------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"token {self._api_key}",
            "Content-Type": "application/json",
        }

    def _query_ecosystem(
        self, ecosystem: str, since: datetime
    ) -> list[RawThreat]:
        """Query Snyk for a single ecosystem and return matching threats."""
        # Map internal ecosystem names to Snyk package types
        eco_map = {"npm": "npm", "pip": "pip", "golang": "golang"}
        pkg_type = eco_map.get(ecosystem, ecosystem)

        url = f"{_SNYK_API}/test/{pkg_type}"

        # Snyk v1 API uses POST /test/{type} for individual packages.
        # For bulk discovery we use the listing endpoint when available.
        list_url = f"{_SNYK_API}/org/{{orgId}}/audit"  # needs org context

        # Fallback: use the general vulnerability search
        search_url = f"{_SNYK_API}/vulnerabilities"
        resp = requests.get(
            search_url,
            headers=self._headers(),
            params={
                "type": pkg_type,
                "modifiedSince": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()

        threats: list[RawThreat] = []
        for vuln in data.get("vulnerabilities", data.get("results", [])):
            raw = self._parse_vuln(vuln, ecosystem)
            if raw is not None:
                threats.append(raw)

        return threats

    def _parse_vuln(self, vuln: dict, ecosystem: str) -> RawThreat | None:
        """Parse a Snyk vulnerability into a RawThreat."""
        vuln_id = vuln.get("id", vuln.get("identifiers", {}).get("CVE", [""])[0])
        if not vuln_id:
            return None

        title = vuln.get("title", vuln_id)
        description = vuln.get("description", "")

        # Exploit maturity enrichment
        exploit_maturity = vuln.get("exploit", "No Known Exploit")
        if exploit_maturity not in ("No Known Exploit",):
            description = f"[Exploit: {exploit_maturity}] {description}"

        severity = vuln.get("severity", "medium").lower()
        if severity not in ("critical", "high", "medium", "low"):
            severity = "medium"

        published = self._parse_dt(vuln.get("publicationTime", ""))
        updated = self._parse_dt(vuln.get("modificationTime", ""))

        # Affected package info
        package_name = vuln.get("packageName", "")
        affected_versions = vuln.get("semver", {}).get("vulnerable", "")
        if isinstance(affected_versions, list):
            affected_versions = ", ".join(affected_versions)

        references = vuln.get("references", [])
        if isinstance(references, list) and references and isinstance(references[0], dict):
            references = [r.get("url", "") for r in references if r.get("url")]

        eco_map = {"pip": "pypi", "npm": "npm", "golang": "go"}

        return RawThreat(
            source="snyk",
            threat_id=vuln_id,
            title=title,
            description=description,
            severity=severity,
            published=published,
            updated=updated,
            category="vulnerability",
            affected_ecosystem=eco_map.get(ecosystem, "general"),
            affected_packages=[package_name] if package_name else [],
            affected_versions=affected_versions,
            references=references,
            raw_data=vuln,
        )

    @staticmethod
    def _parse_dt(s: str) -> datetime:
        if not s:
            return datetime.utcnow()
        for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                continue
        return datetime.utcnow()
