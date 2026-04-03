"""Security blog RSS/Atom feed aggregator.

Parses multiple RSS and Atom feeds using feedparser, keyword-filters
entries for supply-chain relevance, and extracts package names from text.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from time import mktime

import feedparser

from .. import RawThreat
from . import ThreatSource

log = logging.getLogger(__name__)

# Package-install patterns used to extract package names from text.
_PKG_PATTERNS: list[re.Pattern] = [
    re.compile(r"pip\s+install\s+([A-Za-z0-9_\-\.]+)"),
    re.compile(r"npm\s+install\s+([A-Za-z0-9_\-\.@/]+)"),
    re.compile(r"""require\s*\(\s*['"]([A-Za-z0-9_\-\.@/]+)['"]\s*\)"""),
    re.compile(r"gem\s+install\s+([A-Za-z0-9_\-\.]+)"),
    re.compile(r"go\s+get\s+([A-Za-z0-9_\-\./]+)"),
]

# Default feeds with per-feed keyword filters.
DEFAULT_FEEDS: list[dict] = [
    {
        "url": "https://blog.phylum.io/rss/",
        "keywords": ["supply chain", "malware", "dependency", "typosquat", "npm", "pypi"],
    },
    {
        "url": "https://socket.dev/blog/feed",
        "keywords": ["supply chain", "malware", "dependency", "npm", "pypi"],
    },
    {
        "url": "https://www.reversinglabs.com/blog/rss.xml",
        "keywords": ["supply chain", "malware", "package", "open source"],
    },
    {
        "url": "https://blog.sonatype.com/rss.xml",
        "keywords": ["supply chain", "malware", "dependency", "maven", "npm", "pypi"],
    },
    {
        "url": "https://snyk.io/blog/feed/",
        "keywords": ["supply chain", "vulnerability", "dependency", "malware"],
    },
]


class RSSFeedSource(ThreatSource):
    """Aggregate security blog RSS/Atom feeds."""

    def __init__(self, feeds: list[dict] | None = None) -> None:
        """Initialise with a list of feed configs.

        Each entry should be ``{"url": "...", "keywords": ["...", ...]}``.
        """
        self._feeds = feeds or DEFAULT_FEEDS

    # -- ThreatSource interface -----------------------------------------------

    def source_name(self) -> str:
        return "rss_feeds"

    def fetch_since(self, last_fetch: datetime) -> list[RawThreat]:
        """Parse all configured feeds and return keyword-matched entries."""
        threats: list[RawThreat] = []

        for feed_cfg in self._feeds:
            url = feed_cfg.get("url", "")
            keywords = [kw.lower() for kw in feed_cfg.get("keywords", [])]

            try:
                entries = self._fetch_feed(url, keywords, last_fetch)
                threats.extend(entries)
            except Exception as exc:
                log.error("RSS feed error for %s: %s", url, exc)

        log.info("RSS feeds: fetched %d entries from %d feeds", len(threats), len(self._feeds))
        return threats

    # -- internal -------------------------------------------------------------

    def _fetch_feed(
        self, url: str, keywords: list[str], since: datetime
    ) -> list[RawThreat]:
        feed = feedparser.parse(url)

        if feed.bozo and not feed.entries:
            log.warning("Feed parse error for %s: %s", url, feed.bozo_exception)
            return []

        results: list[RawThreat] = []

        for entry in feed.entries:
            published = self._entry_date(entry)
            if published <= since:
                continue

            title = entry.get("title", "")
            summary = entry.get("summary", entry.get("description", ""))
            content = ""
            if entry.get("content"):
                content = entry["content"][0].get("value", "")

            full_text = f"{title} {summary} {content}".lower()

            if keywords and not any(kw in full_text for kw in keywords):
                continue

            # Extract package names from text
            packages = self._extract_packages(full_text)

            # Determine category and ecosystem
            category = self._classify(full_text)
            ecosystem = self._detect_ecosystem(full_text)

            link = entry.get("link", "")
            threat_id = f"rss:{link}" if link else f"rss:{title[:80]}"

            results.append(
                RawThreat(
                    source="rss_feeds",
                    threat_id=threat_id,
                    title=title,
                    description=summary[:2000],
                    severity=self._infer_severity(full_text),
                    published=published,
                    updated=published,
                    category=category,
                    affected_ecosystem=ecosystem,
                    affected_packages=packages,
                    references=[link] if link else [],
                    raw_data={"url": url, "entry_link": link},
                )
            )

        return results

    @staticmethod
    def _extract_packages(text: str) -> list[str]:
        packages: list[str] = []
        for pattern in _PKG_PATTERNS:
            for match in pattern.finditer(text):
                pkg = match.group(1)
                if pkg and pkg not in packages:
                    packages.append(pkg)
        return packages

    @staticmethod
    def _classify(text: str) -> str:
        if any(kw in text for kw in ("malware", "malicious", "trojan", "backdoor")):
            return "malware"
        if any(kw in text for kw in ("vulnerability", "cve-", "exploit")):
            return "vulnerability"
        if any(kw in text for kw in ("attack", "technique", "payload")):
            return "attack_technique"
        return "advisory"

    @staticmethod
    def _detect_ecosystem(text: str) -> str:
        if any(kw in text for kw in ("pypi", "pip install", "python")):
            return "pypi"
        if any(kw in text for kw in ("npm", "node", "javascript", "require(")):
            return "npm"
        if any(kw in text for kw in ("golang", "go get", "go module")):
            return "go"
        if any(kw in text for kw in ("maven", "gradle", "java")):
            return "maven"
        return "general"

    @staticmethod
    def _infer_severity(text: str) -> str:
        if any(kw in text for kw in ("critical", "rce", "remote code execution")):
            return "critical"
        if any(kw in text for kw in ("high", "malware", "malicious", "backdoor")):
            return "high"
        if any(kw in text for kw in ("medium", "vulnerability")):
            return "medium"
        return "low"

    @staticmethod
    def _entry_date(entry) -> datetime:
        for attr in ("published_parsed", "updated_parsed"):
            parsed = getattr(entry, attr, None)
            if parsed:
                try:
                    return datetime.fromtimestamp(mktime(parsed))
                except (ValueError, OverflowError):
                    continue
        return datetime.utcnow()
