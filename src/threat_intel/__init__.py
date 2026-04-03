"""Threat intelligence module — data models and shared types."""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class RawThreat:
    """Raw threat data from any source collector."""
    source: str
    threat_id: str
    title: str
    description: str
    severity: str  # critical | high | medium | low
    published: datetime
    updated: datetime
    category: str  # vulnerability | malware | attack_technique | advisory
    affected_ecosystem: str  # pypi | npm | go | general
    affected_packages: list[str] = field(default_factory=list)
    affected_versions: str = ""
    references: list[str] = field(default_factory=list)
    raw_data: dict = field(default_factory=dict)


@dataclass
class AffectedPackage:
    """Package affected by a threat."""
    name: str
    ecosystem: str
    versions: str  # Version range
    fixed_version: str = ""


@dataclass
class NormalisedThreat:
    """Deduplicated, classified threat record."""
    threat_id: str
    aliases: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    severity: str = ""
    category: str = ""
    affected_ecosystem: str = ""
    affected_packages: list[AffectedPackage] = field(default_factory=list)
    attack_vector: str = ""  # dependency | code_pattern | config | readme_injection
    detection_type: str = ""  # package_match | pattern_match | ast_match
    published: datetime = field(default_factory=datetime.now)
    sources: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    rule_generatable: bool = False
    rule_hint: str = ""


@dataclass
class ImpactRecord:
    """Record of a threat's impact on an indexed repo."""
    threat_id: str
    affected_repo: str
    impact_type: str  # malicious_dependency | vulnerable_dependency | pattern_match | repo_advisory
    severity: str
    current_trust_score: float = 0.0
    recommended_action: str = ""  # quarantine | reduce_score | re_validate | monitor
    detail: str = ""
    assessed_at: datetime = field(default_factory=datetime.now)
