"""Threat normalisation — dedup, merge, classify raw threats into NormalisedThreats."""

import logging
import re
from difflib import SequenceMatcher

from . import AffectedPackage, NormalisedThreat, RawThreat

log = logging.getLogger(__name__)

# CVE and GHSA ID patterns
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")

# Attack vector classification keywords
_VECTOR_KEYWORDS: dict[str, list[str]] = {
    "dependency": ["dependency", "package", "supply chain", "typosquat", "install script"],
    "code_pattern": ["malware", "backdoor", "trojan", "obfuscated", "eval(", "exec("],
    "config": ["misconfiguration", "default credentials", "exposed", "insecure default"],
    "readme_injection": ["readme", "markdown injection", "badge", "phishing link"],
}

# Detection type mapping by category
_DETECTION_BY_CATEGORY: dict[str, str] = {
    "malware": "package_match",
    "vulnerability": "package_match",
    "attack_technique": "pattern_match",
    "advisory": "package_match",
}

_FUZZY_THRESHOLD = 0.85


def _extract_ids(threat: RawThreat) -> tuple[set[str], set[str]]:
    """Extract CVE and GHSA IDs from a raw threat's ID, title, description, and references."""
    text = f"{threat.threat_id} {threat.title} {threat.description} " + " ".join(
        threat.references
    )
    cves = set(_CVE_RE.findall(text))
    ghsas = set(_GHSA_RE.findall(text))
    return cves, ghsas


def _package_version_key(threat: RawThreat) -> str | None:
    """Build a dedup key from affected packages + versions."""
    if not threat.affected_packages:
        return None
    pkgs = sorted(threat.affected_packages)
    return f"{threat.affected_ecosystem}:{'|'.join(pkgs)}:{threat.affected_versions}"


def _classify_attack_vector(category: str, description: str) -> str:
    """Classify the attack vector based on category and description text."""
    desc_lower = description.lower()
    for vector, keywords in _VECTOR_KEYWORDS.items():
        if any(kw in desc_lower for kw in keywords):
            return vector
    # Fallback by category
    if category in ("malware",):
        return "dependency"
    if category in ("attack_technique",):
        return "code_pattern"
    return "dependency"


def _classify_detection_type(category: str) -> str:
    """Map category to detection type."""
    return _DETECTION_BY_CATEGORY.get(category, "pattern_match")


def _is_rule_generatable(category: str, description: str, title: str) -> bool:
    """Determine if a normalised threat can produce an auto-generated rule."""
    lower = f"{title} {description}".lower()
    # Malicious packages are always rule-generatable
    if category == "malware":
        return True
    # Known CVEs with affected packages
    if _CVE_RE.search(title) or _CVE_RE.search(description):
        return True
    # New attack patterns / techniques
    attack_signals = [
        "new technique", "novel attack", "zero-day", "0-day",
        "attack pattern", "in the wild", "actively exploited",
    ]
    if any(sig in lower for sig in attack_signals):
        return True
    return False


def _generate_rule_hint(category: str, affected_packages: list[str], description: str) -> str:
    """Generate a suggested detection approach for the threat."""
    if category == "malware" and affected_packages:
        return f"Block package install: {', '.join(affected_packages[:5])}"
    if category == "vulnerability" and affected_packages:
        return f"Flag vulnerable versions of: {', '.join(affected_packages[:5])}"
    if category == "attack_technique":
        return "Add pattern-match rule for attack indicators described in advisory"
    return "Review and assess for manual rule creation"


def _merge_into(group: list[RawThreat]) -> NormalisedThreat:
    """Merge a group of matched RawThreats into a single NormalisedThreat."""
    all_cves: set[str] = set()
    all_ghsas: set[str] = set()
    all_refs: set[str] = set()
    all_sources: set[str] = set()
    all_packages: dict[str, AffectedPackage] = {}

    # Pick the most severe
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    best_severity = "low"
    best_title = ""
    best_description = ""
    best_category = ""
    best_ecosystem = ""
    earliest_published = group[0].published

    for raw in group:
        cves, ghsas = _extract_ids(raw)
        all_cves.update(cves)
        all_ghsas.update(ghsas)
        all_refs.update(raw.references)
        all_sources.add(raw.source)

        if severity_order.get(raw.severity, 0) > severity_order.get(best_severity, 0):
            best_severity = raw.severity

        if len(raw.description) > len(best_description):
            best_description = raw.description
            best_title = raw.title

        if raw.category:
            best_category = raw.category
        if raw.affected_ecosystem:
            best_ecosystem = raw.affected_ecosystem

        if raw.published < earliest_published:
            earliest_published = raw.published

        for pkg_name in raw.affected_packages:
            if pkg_name not in all_packages:
                all_packages[pkg_name] = AffectedPackage(
                    name=pkg_name,
                    ecosystem=raw.affected_ecosystem,
                    versions=raw.affected_versions,
                )

    # Choose primary ID: prefer CVE, then GHSA, then first raw threat_id
    if all_cves:
        primary_id = sorted(all_cves)[0]
    elif all_ghsas:
        primary_id = sorted(all_ghsas)[0]
    else:
        primary_id = group[0].threat_id

    aliases = sorted((all_cves | all_ghsas) - {primary_id})
    pkg_names = list(all_packages.keys())

    attack_vector = _classify_attack_vector(best_category, best_description)
    detection_type = _classify_detection_type(best_category)
    rule_gen = _is_rule_generatable(best_category, best_description, best_title)
    rule_hint = _generate_rule_hint(best_category, pkg_names, best_description) if rule_gen else ""

    return NormalisedThreat(
        threat_id=primary_id,
        aliases=aliases,
        title=best_title or group[0].title,
        description=best_description or group[0].description,
        severity=best_severity,
        category=best_category or group[0].category,
        affected_ecosystem=best_ecosystem or group[0].affected_ecosystem,
        affected_packages=list(all_packages.values()),
        attack_vector=attack_vector,
        detection_type=detection_type,
        published=earliest_published,
        sources=sorted(all_sources),
        references=sorted(all_refs),
        rule_generatable=rule_gen,
        rule_hint=rule_hint,
    )


def normalise(raw_threats: list[RawThreat]) -> list[NormalisedThreat]:
    """Deduplicate and normalise raw threats into NormalisedThreats.

    Dedup cascade:
      1. Match by CVE ID across sources
      2. Match by GHSA ID across sources
      3. Match by package+version key
      4. Fuzzy title match (SequenceMatcher ratio > 0.85)
    """
    if not raw_threats:
        return []

    # Build groups — each group is a list of RawThreats that describe the same issue
    groups: list[list[RawThreat]] = []
    assigned: set[int] = set()

    # Index by CVE, GHSA, and package key
    cve_index: dict[str, int] = {}
    ghsa_index: dict[str, int] = {}
    pkg_index: dict[str, int] = {}

    for i, raw in enumerate(raw_threats):
        if i in assigned:
            continue

        cves, ghsas = _extract_ids(raw)
        pkg_key = _package_version_key(raw)

        # Check if this threat matches an existing group
        target_group: int | None = None

        for cve in cves:
            if cve in cve_index:
                target_group = cve_index[cve]
                break

        if target_group is None:
            for ghsa in ghsas:
                if ghsa in ghsa_index:
                    target_group = ghsa_index[ghsa]
                    break

        if target_group is None and pkg_key and pkg_key in pkg_index:
            target_group = pkg_index[pkg_key]

        # Fuzzy title match against existing groups
        if target_group is None:
            for gi, group in enumerate(groups):
                ratio = SequenceMatcher(
                    None, raw.title.lower(), group[0].title.lower()
                ).ratio()
                if ratio > _FUZZY_THRESHOLD:
                    target_group = gi
                    break

        if target_group is not None:
            groups[target_group].append(raw)
        else:
            target_group = len(groups)
            groups.append([raw])

        assigned.add(i)

        # Update indices
        for cve in cves:
            cve_index.setdefault(cve, target_group)
        for ghsa in ghsas:
            ghsa_index.setdefault(ghsa, target_group)
        if pkg_key:
            pkg_index.setdefault(pkg_key, target_group)

    # Merge each group into a NormalisedThreat
    results = [_merge_into(group) for group in groups]
    log.info(
        "Normalised %d raw threats into %d unique threats",
        len(raw_threats),
        len(results),
    )
    return results
