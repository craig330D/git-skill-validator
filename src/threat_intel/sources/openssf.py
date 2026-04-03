"""OpenSSF Scorecard client.

Retrieves security scorecard metrics for GitHub repositories from
the OpenSSF Scorecard API and returns them as advisory-type RawThreats.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime
from pathlib import Path

import requests

from .. import RawThreat
from . import ThreatSource

log = logging.getLogger(__name__)

_SCORECARD_API = "https://api.securityscorecards.dev"
_CACHE_DIR = Path.home() / ".git-skill-validator" / "scorecard_cache"
_CACHE_TTL_SECONDS = 7 * 24 * 60 * 60  # 1 week


class OpenSSFSource(ThreatSource):
    """Fetch OpenSSF Scorecard data for tracked repositories."""

    def __init__(self, repos: list[str] | None = None) -> None:
        """Initialise with a list of repos as 'owner/repo' strings."""
        self._repos: list[str] = repos or []
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)

    # -- ThreatSource interface -----------------------------------------------

    def source_name(self) -> str:
        return "openssf_scorecard"

    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Return scorecard advisories for all tracked repos.

        Scorecards are cached per repo and refreshed weekly.
        """
        threats: list[RawThreat] = []

        for repo in self._repos:
            try:
                scorecard = self._get_scorecard(repo)
                if scorecard is not None:
                    raw = self._scorecard_to_threat(repo, scorecard)
                    if raw is not None:
                        threats.append(raw)
            except requests.RequestException as exc:
                log.error("OpenSSF Scorecard request failed for %s: %s", repo, exc)
            except (KeyError, ValueError) as exc:
                log.error("OpenSSF Scorecard parse error for %s: %s", repo, exc)

        log.info("OpenSSF Scorecard: fetched %d scorecards", len(threats))
        return threats

    # -- caching --------------------------------------------------------------

    def _cache_path(self, repo: str) -> Path:
        safe = repo.replace("/", "__")
        return _CACHE_DIR / f"{safe}.json"

    def _read_cache(self, repo: str) -> dict | None:
        path = self._cache_path(repo)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text())
            fetched_at = data.get("_fetched_at", 0)
            if time.time() - fetched_at < _CACHE_TTL_SECONDS:
                return data
        except (json.JSONDecodeError, OSError):
            pass
        return None

    def _write_cache(self, repo: str, data: dict) -> None:
        data["_fetched_at"] = time.time()
        try:
            self._cache_path(repo).write_text(json.dumps(data))
        except OSError as exc:
            log.warning("Could not write scorecard cache for %s: %s", repo, exc)

    # -- API ------------------------------------------------------------------

    def _get_scorecard(self, repo: str) -> dict | None:
        cached = self._read_cache(repo)
        if cached is not None:
            return cached

        url = f"{_SCORECARD_API}/projects/github.com/{repo}"
        resp = requests.get(url, timeout=30)

        if resp.status_code == 404:
            log.debug("No scorecard found for %s", repo)
            return None

        resp.raise_for_status()
        data = resp.json()
        self._write_cache(repo, data)
        return data

    # -- conversion -----------------------------------------------------------

    def _scorecard_to_threat(self, repo: str, scorecard: dict) -> RawThreat | None:
        """Convert a scorecard response into an advisory RawThreat."""
        overall_score = scorecard.get("score", -1)
        if overall_score < 0:
            return None

        checks = scorecard.get("checks", [])
        check_summary = {
            c["name"]: c.get("score", -1) for c in checks if "name" in c
        }

        # Flag low-scoring checks
        warnings: list[str] = []
        for name, score in check_summary.items():
            if 0 <= score <= 3:
                warnings.append(f"{name}={score}/10")

        severity = self._score_to_severity(overall_score)

        description_parts = [
            f"OpenSSF Scorecard for {repo}: overall {overall_score}/10.",
        ]
        if warnings:
            description_parts.append(f"Low scores: {', '.join(warnings)}.")

        date_str = scorecard.get("date", "")
        updated = self._parse_dt(date_str) if date_str else datetime.utcnow()

        return RawThreat(
            source="openssf_scorecard",
            threat_id=f"scorecard:{repo}",
            title=f"Scorecard: {repo} ({overall_score}/10)",
            description=" ".join(description_parts),
            severity=severity,
            published=updated,
            updated=updated,
            category="advisory",
            affected_ecosystem="general",
            references=[f"https://securityscorecards.dev/viewer/?uri=github.com/{repo}"],
            raw_data=scorecard,
        )

    @staticmethod
    def _score_to_severity(score: float) -> str:
        if score <= 2:
            return "critical"
        if score <= 4:
            return "high"
        if score <= 6:
            return "medium"
        return "low"

    @staticmethod
    def _parse_dt(s: str) -> datetime:
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                continue
        return datetime.utcnow()
