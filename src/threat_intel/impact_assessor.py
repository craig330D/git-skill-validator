"""Retroactive impact assessment — check indexed repos against new threats."""

import logging
from datetime import datetime

from qdrant_client import QdrantClient
from qdrant_client.models import Filter, FieldCondition, MatchValue

from . import ImpactRecord, NormalisedThreat

log = logging.getLogger(__name__)

# Manifest filenames we search for when looking for package dependencies
_MANIFEST_FILES = {
    "pypi": ["requirements.txt", "setup.py", "setup.cfg", "pyproject.toml", "Pipfile"],
    "npm": ["package.json", "package-lock.json", "yarn.lock"],
    "go": ["go.mod", "go.sum"],
    "crates.io": ["Cargo.toml", "Cargo.lock"],
    "rust": ["Cargo.toml", "Cargo.lock"],
    "pip": ["requirements.txt", "setup.py", "setup.cfg", "pyproject.toml"],
}

# Severity -> recommended action mapping
_ACTION_MAP = {
    "critical": "quarantine",
    "high": "reduce_score",
    "medium": "re_validate",
    "low": "monitor",
}


class ImpactAssessor:
    """Assess impact of new threats on indexed repositories via Qdrant."""

    def __init__(self, config: dict):
        qdrant_cfg = config.get("qdrant", {})
        self._host = qdrant_cfg.get("host", "localhost")
        self._port = qdrant_cfg.get("port", 6333)
        self._collection = qdrant_cfg.get("collection", "git-skills")
        self._score_adjustments = config.get("impact_assessment", {}).get(
            "score_adjustments", {}
        )
        self._client: QdrantClient | None = None

    def _connect(self) -> QdrantClient:
        if self._client is None:
            self._client = QdrantClient(host=self._host, port=self._port)
        return self._client

    def assess(self, threats: list[NormalisedThreat]) -> list[ImpactRecord]:
        """Run impact assessment for a list of normalised threats.

        Returns ImpactRecords for every repo/threat combination found.
        """
        records: list[ImpactRecord] = []
        for threat in threats:
            try:
                hits = self._assess_single(threat)
                records.extend(hits)
            except Exception:
                log.exception("Impact assessment failed for %s", threat.threat_id)
        log.info(
            "Impact assessment complete: %d threats checked, %d impacts found",
            len(threats),
            len(records),
        )
        return records

    def assess_single(self, threat: NormalisedThreat) -> list[ImpactRecord]:
        """Public wrapper for assessing a single threat."""
        try:
            return self._assess_single(threat)
        except Exception:
            log.exception("Impact assessment failed for %s", threat.threat_id)
            return []

    # ------------------------------------------------------------------
    # Internal strategies
    # ------------------------------------------------------------------

    def _assess_single(self, threat: NormalisedThreat) -> list[ImpactRecord]:
        """Route to the correct strategy based on detection_type / category."""
        records: list[ImpactRecord] = []

        if threat.detection_type == "package_match" or threat.affected_packages:
            records.extend(self._check_package_threat(threat))

        if threat.detection_type == "pattern_match":
            records.extend(self._check_pattern_threat(threat))

        if threat.attack_vector == "repo_advisory" or threat.category == "advisory":
            records.extend(self._check_repo_threat(threat))

        # Fallback: if no specific strategy matched, try package if we have them
        if not records and threat.affected_packages:
            records.extend(self._check_package_threat(threat))

        return records

    def _check_package_threat(self, threat: NormalisedThreat) -> list[ImpactRecord]:
        """Search Qdrant for manifest chunks containing affected package names."""
        client = self._connect()
        records: list[ImpactRecord] = []
        seen_repos: set[str] = set()

        ecosystem = threat.affected_ecosystem.lower()
        manifest_names = _MANIFEST_FILES.get(ecosystem, [])

        for pkg in threat.affected_packages:
            search_text = pkg.name

            try:
                # Scroll through chunks, filtering by file type hints
                scroll_filter = None
                if manifest_names:
                    # Try to filter by source filename if the payload has it
                    scroll_filter = Filter(
                        should=[
                            FieldCondition(
                                key="file_name",
                                match=MatchValue(value=fname),
                            )
                            for fname in manifest_names
                        ]
                    )

                results, _ = client.scroll(
                    collection_name=self._collection,
                    scroll_filter=scroll_filter,
                    limit=500,
                    with_payload=True,
                )

                for point in results:
                    payload = point.payload or {}
                    content = payload.get("content", "") or payload.get("text", "")
                    repo = payload.get("repo_url", "") or payload.get("repo", "")

                    if not repo or not content:
                        continue

                    if search_text.lower() in content.lower():
                        repo_key = f"{threat.threat_id}:{repo}"
                        if repo_key in seen_repos:
                            continue
                        seen_repos.add(repo_key)

                        action = self._recommended_action(threat)
                        records.append(
                            ImpactRecord(
                                threat_id=threat.threat_id,
                                affected_repo=repo,
                                impact_type=self._impact_type(threat),
                                severity=threat.severity,
                                recommended_action=action,
                                detail=f"Package '{pkg.name}' ({pkg.versions}) found in manifest",
                                assessed_at=datetime.utcnow(),
                            )
                        )

            except Exception:
                log.exception(
                    "Qdrant query failed for package %s (%s)", pkg.name, threat.threat_id
                )

        return records

    def _check_pattern_threat(self, threat: NormalisedThreat) -> list[ImpactRecord]:
        """Search Qdrant for code chunks matching threat patterns/keywords."""
        client = self._connect()
        records: list[ImpactRecord] = []
        seen_repos: set[str] = set()

        # Extract keywords from the rule hint or title
        keywords = self._extract_keywords(threat)
        if not keywords:
            return records

        try:
            results, _ = client.scroll(
                collection_name=self._collection,
                limit=500,
                with_payload=True,
            )

            for point in results:
                payload = point.payload or {}
                content = payload.get("content", "") or payload.get("text", "")
                repo = payload.get("repo_url", "") or payload.get("repo", "")
                if not repo or not content:
                    continue

                content_lower = content.lower()
                matched_kw = [kw for kw in keywords if kw.lower() in content_lower]

                if matched_kw:
                    repo_key = f"{threat.threat_id}:{repo}"
                    if repo_key in seen_repos:
                        continue
                    seen_repos.add(repo_key)

                    action = self._recommended_action(threat)
                    records.append(
                        ImpactRecord(
                            threat_id=threat.threat_id,
                            affected_repo=repo,
                            impact_type="pattern_match",
                            severity=threat.severity,
                            recommended_action=action,
                            detail=f"Pattern keywords matched: {', '.join(matched_kw)}",
                            assessed_at=datetime.utcnow(),
                        )
                    )

        except Exception:
            log.exception("Pattern threat check failed for %s", threat.threat_id)

        return records

    def _check_repo_threat(self, threat: NormalisedThreat) -> list[ImpactRecord]:
        """Check if any indexed repo IS the affected repo (e.g., repo compromise)."""
        client = self._connect()
        records: list[ImpactRecord] = []

        # Pull repo identifiers from references or title
        repo_hints = self._extract_repo_urls(threat)
        if not repo_hints:
            return records

        for repo_url in repo_hints:
            try:
                scroll_filter = Filter(
                    must=[
                        FieldCondition(
                            key="repo_url",
                            match=MatchValue(value=repo_url),
                        )
                    ]
                )

                results, _ = client.scroll(
                    collection_name=self._collection,
                    scroll_filter=scroll_filter,
                    limit=1,
                    with_payload=True,
                )

                if results:
                    records.append(
                        ImpactRecord(
                            threat_id=threat.threat_id,
                            affected_repo=repo_url,
                            impact_type="repo_advisory",
                            severity=threat.severity,
                            recommended_action="quarantine",
                            detail=f"Indexed repo directly affected: {threat.title}",
                            assessed_at=datetime.utcnow(),
                        )
                    )

            except Exception:
                log.exception(
                    "Repo threat check failed for %s (%s)", repo_url, threat.threat_id
                )

        return records

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _recommended_action(self, threat: NormalisedThreat) -> str:
        severity = (threat.severity or "medium").lower()
        return _ACTION_MAP.get(severity, "monitor")

    def _impact_type(self, threat: NormalisedThreat) -> str:
        if threat.category == "malware":
            return "malicious_dependency"
        if threat.category == "vulnerability":
            sev = (threat.severity or "").lower()
            return f"vulnerable_dependency_{sev}" if sev else "vulnerable_dependency"
        return "pattern_match"

    def _extract_keywords(self, threat: NormalisedThreat) -> list[str]:
        """Extract search keywords from threat hint, title, and description."""
        keywords: list[str] = []
        if threat.rule_hint:
            keywords.extend(threat.rule_hint.split())
        # Add significant words from the title (skip short/common words)
        if threat.title:
            for word in threat.title.split():
                cleaned = word.strip("()[].,;:'\"").lower()
                if len(cleaned) > 4 and cleaned not in {
                    "could", "would", "should", "there", "their", "about", "which",
                    "where", "these", "those", "after", "before", "through",
                }:
                    keywords.append(cleaned)
        return list(set(keywords))[:10]  # Cap at 10 keywords

    def _extract_repo_urls(self, threat: NormalisedThreat) -> list[str]:
        """Extract GitHub/GitLab repo URLs from threat references."""
        repo_urls: list[str] = []
        for ref in threat.references:
            ref_lower = ref.lower()
            if "github.com/" in ref_lower or "gitlab.com/" in ref_lower:
                # Normalise to base repo URL (owner/repo)
                parts = ref.split("/")
                for i, part in enumerate(parts):
                    if part in ("github.com", "gitlab.com") and i + 2 < len(parts):
                        base = "/".join(parts[: i + 3])
                        repo_urls.append(base)
                        break
        return list(set(repo_urls))
