"""Auto rule creation from normalised threats.

Converts NormalisedThreat records into YAML detection rules written to rules/auto/.
"""

import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import NormalisedThreat

log = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_AUTO_RULES_DIR = _PROJECT_ROOT / "rules" / "auto"
_HEADER_COMMENT = "# AUTO-GENERATED \u2014 do not manually edit\n"

# Maximum new rules per invocation (configurable via generate_rules kwarg)
DEFAULT_MAX_RULES_PER_DAY = 50

# Rule expiry window
_RULE_TTL_DAYS = 90

# Category -> output filename mapping
_CATEGORY_FILES: dict[str, str] = {
    "malware": "malware_packages.yaml",
    "vulnerability": "cve_rules.yaml",
    "attack_technique": "attack_patterns.yaml",
    "advisory": "deprecated_deps.yaml",
}

# Category -> rule type prefix
_TYPE_PREFIX: dict[str, str] = {
    "malware": "MAL",
    "vulnerability": "CVE",
    "attack_technique": "ATK",
    "advisory": "DEP",
}


def _build_detection(threat: NormalisedThreat) -> dict:
    """Build the detection config block for a rule based on threat category."""
    category = threat.category

    if category == "malware":
        # Package name match
        return {
            "type": "package_match",
            "packages": [
                {
                    "name": pkg.name,
                    "ecosystem": pkg.ecosystem,
                }
                for pkg in threat.affected_packages
            ],
            "action": "block",
        }

    if category == "vulnerability":
        # Package + version match
        return {
            "type": "package_version_match",
            "packages": [
                {
                    "name": pkg.name,
                    "ecosystem": pkg.ecosystem,
                    "vulnerable_versions": pkg.versions,
                    "fixed_version": pkg.fixed_version,
                }
                for pkg in threat.affected_packages
            ],
            "action": "warn",
        }

    if category == "attack_technique":
        # Regex pattern detection
        hint = threat.rule_hint or threat.description[:200]
        return {
            "type": "pattern_match",
            "patterns": [hint],
            "file_types": [".py", ".js", ".ts", ".sh", ".yml", ".yaml"],
            "action": "flag",
        }

    # advisory / deprecated
    return {
        "type": "package_match",
        "packages": [
            {
                "name": pkg.name,
                "ecosystem": pkg.ecosystem,
            }
            for pkg in threat.affected_packages
        ],
        "action": "warn",
    }


def _make_rule_id(category: str, date_str: str, seq: int) -> str:
    """Generate rule ID: AUTO-{type}-{date}-{seq}."""
    prefix = _TYPE_PREFIX.get(category, "GEN")
    return f"AUTO-{prefix}-{date_str}-{seq:03d}"


def _load_existing_rules(filepath: Path) -> dict:
    """Load existing auto-generated rules from a YAML file."""
    if not filepath.exists():
        return {"rules": []}
    with open(filepath) as f:
        content = f.read()
    # Strip header comment before parsing
    content = content.replace(_HEADER_COMMENT, "")
    data = yaml.safe_load(content)
    return data if data and "rules" in data else {"rules": []}


def _count_today_rules(rules_dir: Path, today: str) -> int:
    """Count rules generated today across all auto rule files."""
    count = 0
    if not rules_dir.exists():
        return 0
    for filepath in rules_dir.glob("*.yaml"):
        data = _load_existing_rules(filepath)
        for rule in data.get("rules", []):
            rule_id = rule.get("id", "")
            # AUTO-{type}-{date}-{seq} — date is positions 2
            parts = rule_id.split("-")
            if len(parts) >= 4:
                rule_date = parts[2]
                if rule_date == today:
                    count += 1
    return count


def generate_rules(
    threats: list[NormalisedThreat],
    *,
    max_per_day: int = DEFAULT_MAX_RULES_PER_DAY,
) -> list[dict]:
    """Generate YAML detection rules from normalised threats.

    Returns list of generated rule dicts. Rules are written to rules/auto/.
    Only processes threats where rule_generatable is True.
    """
    _AUTO_RULES_DIR.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    today = now.strftime("%Y%m%d")
    expires = (now + timedelta(days=_RULE_TTL_DAYS)).isoformat()
    generated_at = now.isoformat()

    # Check daily budget
    existing_today = _count_today_rules(_AUTO_RULES_DIR, today)
    budget = max_per_day - existing_today
    if budget <= 0:
        log.warning(
            "Daily rule generation limit reached (%d). Skipping.", max_per_day
        )
        return []

    # Filter to rule-generatable threats
    eligible = [t for t in threats if t.rule_generatable]
    if not eligible:
        log.info("No rule-generatable threats to process.")
        return []

    # Group by output file
    file_groups: dict[str, list[NormalisedThreat]] = {}
    for threat in eligible:
        filename = _CATEGORY_FILES.get(threat.category, "attack_patterns.yaml")
        file_groups.setdefault(filename, []).append(threat)

    generated: list[dict] = []
    seq = existing_today + 1

    for filename, group_threats in file_groups.items():
        filepath = _AUTO_RULES_DIR / filename
        existing = _load_existing_rules(filepath)
        existing_threat_ids = {
            r.get("source_threat_id") for r in existing.get("rules", [])
        }

        for threat in group_threats:
            if len(generated) >= budget:
                log.warning("Daily budget exhausted at %d rules.", max_per_day)
                break

            # Skip if rule already exists for this threat
            if threat.threat_id in existing_threat_ids:
                log.debug("Rule already exists for %s, skipping.", threat.threat_id)
                continue

            rule = {
                "id": _make_rule_id(threat.category, today, seq),
                "name": f"Auto: {threat.title[:80]}",
                "description": threat.description[:500],
                "severity": threat.severity,
                "category": threat.category,
                "source_threat_id": threat.threat_id,
                "generated_at": generated_at,
                "expires_at": expires,
                "llm_reviewed": False,
                "detection": _build_detection(threat),
            }

            existing["rules"].append(rule)
            generated.append(rule)
            seq += 1

        # Write updated rules file
        if any(t.threat_id not in existing_threat_ids for t in group_threats):
            with open(filepath, "w") as f:
                f.write(_HEADER_COMMENT)
                yaml.dump(existing, f, default_flow_style=False, sort_keys=False)
            log.info("Wrote %s with %d rules.", filepath, len(existing["rules"]))

    log.info("Generated %d new auto rules.", len(generated))
    return generated
