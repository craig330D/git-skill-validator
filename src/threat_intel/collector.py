"""Source collector orchestrator.

Instantiates enabled threat intelligence sources, runs fetch_since on
each, aggregates results, and tracks per-source fetch timestamps.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from pathlib import Path

from . import RawThreat
from .config import get_state_path, load_config
from .sources import ThreatSource
from .sources.exploit_db import ExploitDBSource
from .sources.github_advisory import GitHubAdvisorySource
from .sources.npm_advisory import NpmAdvisorySource
from .sources.nvd import NVDSource
from .sources.openssf import OpenSSFSource
from .sources.osv import OSVSource
from .sources.pypi_malware import PyPIMalwareSource
from .sources.rss_feeds import RSSFeedSource
from .sources.snyk import SnykSource

log = logging.getLogger(__name__)

# How far back to look when a source has never been fetched before.
_DEFAULT_LOOKBACK = timedelta(days=7)


class ThreatCollector:
    """Orchestrate collection from all enabled threat intelligence sources."""

    def __init__(self, config: dict | None = None) -> None:
        self._config = config or load_config()
        self._state_path = get_state_path()
        self._state = self._load_state()
        self._sources = self._build_sources()

    # -- public ---------------------------------------------------------------

    def collect(self) -> list[RawThreat]:
        """Run fetch_since on every enabled source and return aggregated results."""
        all_threats: list[RawThreat] = []
        errors = 0

        for source in self._sources:
            name = source.source_name()
            last_fetch = self._last_fetch(name)

            try:
                threats = source.fetch_since(last_fetch)
                all_threats.extend(threats)
                self._update_last_fetch(name)
                log.info("Source %s returned %d threats", name, len(threats))
            except Exception as exc:
                errors += 1
                log.error("Source %s failed: %s", name, exc, exc_info=True)

        self._save_state()

        log.info(
            "Collected %d threats from %d sources (%d errors)",
            len(all_threats),
            len(self._sources),
            errors,
        )

        return all_threats

    @property
    def source_names(self) -> list[str]:
        return [s.source_name() for s in self._sources]

    # -- source construction --------------------------------------------------

    def _build_sources(self) -> list[ThreatSource]:
        """Instantiate all enabled sources based on config."""
        sources: list[ThreatSource] = []
        secrets = self._config.get("secrets", {})
        ti_config = self._config.get("threat_intel", {})
        sources_config = ti_config.get("sources", {})
        enabled = ti_config.get("enabled_sources", [
            "osv", "github_advisory", "pypi_malware", "npm_advisory",
            "nvd", "snyk", "exploit_db", "openssf_scorecard", "rss_feeds",
        ])

        if "osv" in enabled:
            ecosystems = sources_config.get("osv", {}).get("ecosystems", ["PyPI", "npm", "Go", "crates.io"])
            sources.append(OSVSource(ecosystems=ecosystems))

        if "github_advisory" in enabled:
            pat = secrets.get("github_pat", "")
            ecosystems = sources_config.get("github_advisory", {}).get("ecosystems", ["pip", "npm"])
            severity = sources_config.get("github_advisory", {}).get("severity_filter", ["critical", "high", "medium"])
            sources.append(GitHubAdvisorySource(github_pat=pat, ecosystems=ecosystems, severity_filter=severity))

        if "pypi_malware" in enabled:
            sources.append(PyPIMalwareSource())

        if "npm_advisory" in enabled:
            pat = secrets.get("github_pat", "")
            sources.append(NpmAdvisorySource(github_pat=pat))

        if "nvd" in enabled:
            sources.append(NVDSource(api_key=secrets.get("nvd_api_key", "")))

        if "snyk" in enabled:
            sources.append(SnykSource(api_key=secrets.get("snyk_api_key", "")))

        if "exploit_db" in enabled:
            sources.append(ExploitDBSource())

        if "openssf_scorecard" in enabled:
            repos = ti_config.get("scorecard_repos", [])
            sources.append(OpenSSFSource(repos=repos))

        if "rss_feeds" in enabled:
            feeds = ti_config.get("rss_feeds")
            sources.append(RSSFeedSource(feeds=feeds))

        log.info("Enabled sources: %s", [s.source_name() for s in sources])
        return sources

    # -- state management -----------------------------------------------------

    def _load_state(self) -> dict:
        if self._state_path.exists():
            try:
                return json.loads(self._state_path.read_text())
            except (json.JSONDecodeError, OSError) as exc:
                log.warning("Could not load state file: %s", exc)
        return {}

    def _save_state(self) -> None:
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            self._state_path.write_text(json.dumps(self._state, indent=2))
        except OSError as exc:
            log.warning("Could not save state file: %s", exc)

    def _last_fetch(self, source_name: str) -> datetime:
        ts = self._state.get("last_fetch", {}).get(source_name)
        if ts:
            try:
                return datetime.fromisoformat(ts)
            except (ValueError, TypeError):
                pass
        return datetime.utcnow() - _DEFAULT_LOOKBACK

    def _update_last_fetch(self, source_name: str) -> None:
        self._state.setdefault("last_fetch", {})[source_name] = (
            datetime.utcnow().isoformat()
        )
