"""NIST NVD/CVE feed client.

Queries the NVD 2.0 REST API for recently modified CVEs, filtering
for CWEs relevant to supply-chain and code-injection attacks.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime

import requests

from .. import RawThreat
from . import ThreatSource

log = logging.getLogger(__name__)

# CWEs that signal supply-chain or code-injection risk.
RELEVANT_CWES: set[str] = {
    "CWE-94",   # Code injection
    "CWE-78",   # OS command injection
    "CWE-502",  # Deserialisation of untrusted data
    "CWE-829",  # Inclusion of functionality from untrusted control sphere
    "CWE-1321", # Prototype pollution
}

_NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDSource(ThreatSource):
    """Fetch CVEs from the NIST NVD 2.0 API."""

    def __init__(self, api_key: str = "") -> None:
        self._api_key = api_key or os.environ.get("NVD_API_KEY", "")

    # -- ThreatSource interface -----------------------------------------------

    def source_name(self) -> str:
        return "nvd"

    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Return CVEs modified since *last_fetch* that match relevant CWEs."""
        now = datetime.utcnow()
        params: dict[str, str] = {
            "lastModStartDate": last_fetch.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": "200",
        }
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        threats: list[RawThreat] = []
        start_index = 0

        try:
            while True:
                params["startIndex"] = str(start_index)
                resp = requests.get(_NVD_API, params=params, headers=headers, timeout=30)
                resp.raise_for_status()
                data = resp.json()

                for item in data.get("vulnerabilities", []):
                    raw = self._parse_cve(item)
                    if raw is not None:
                        threats.append(raw)

                total = data.get("totalResults", 0)
                start_index += data.get("resultsPerPage", 200)
                if start_index >= total:
                    break
        except requests.RequestException as exc:
            log.error("NVD API request failed: %s", exc)
        except (KeyError, ValueError) as exc:
            log.error("NVD response parse error: %s", exc)

        log.info("NVD: fetched %d relevant CVEs", len(threats))
        return threats

    # -- internal -------------------------------------------------------------

    def _parse_cve(self, vuln: dict) -> RawThreat | None:
        """Parse a single CVE item; return None if CWE is not relevant."""
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")

        # Check CWE relevance
        cwes = self._extract_cwes(cve)
        if not cwes & RELEVANT_CWES:
            return None

        # Severity from CVSS v3.1 (preferred) or v3.0
        severity = "medium"
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30"):
            metric_list = metrics.get(key, [])
            if metric_list:
                severity = metric_list[0].get("cvssData", {}).get(
                    "baseSeverity", "MEDIUM"
                ).lower()
                break

        # Description (English preferred)
        description = ""
        for desc in cve.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description:
            descs = cve.get("descriptions", [])
            description = descs[0].get("value", "") if descs else ""

        # Dates
        published = self._parse_dt(cve.get("published", ""))
        updated = self._parse_dt(cve.get("lastModified", ""))

        # References
        refs = [
            r.get("url", "")
            for r in cve.get("references", [])
            if r.get("url")
        ]

        # Affected packages (best-effort from CPE match strings)
        packages, ecosystem = self._extract_affected(cve)

        return RawThreat(
            source="nvd",
            threat_id=cve_id,
            title=cve_id,
            description=description,
            severity=severity,
            published=published,
            updated=updated,
            category="vulnerability",
            affected_ecosystem=ecosystem,
            affected_packages=packages,
            references=refs,
            raw_data=vuln,
        )

    # -- helpers --------------------------------------------------------------

    @staticmethod
    def _extract_cwes(cve: dict) -> set[str]:
        cwes: set[str] = set()
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                val = desc.get("value", "")
                if val.startswith("CWE-"):
                    cwes.add(val)
        return cwes

    @staticmethod
    def _extract_affected(cve: dict) -> tuple[list[str], str]:
        """Best-effort package/ecosystem extraction from CPE match strings."""
        packages: list[str] = []
        ecosystem = "general"
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    parts = criteria.split(":")
                    if len(parts) >= 5:
                        product = parts[4]
                        if product and product != "*" and product not in packages:
                            packages.append(product)
                        vendor = parts[3]
                        if vendor in ("python", "pypi"):
                            ecosystem = "pypi"
                        elif vendor in ("npmjs", "nodejs"):
                            ecosystem = "npm"
        return packages, ecosystem

    @staticmethod
    def _parse_dt(s: str) -> datetime:
        if not s:
            return datetime.utcnow()
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(s.rstrip("Z"), fmt)
            except ValueError:
                continue
        return datetime.utcnow()
