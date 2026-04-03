"""Daily threat digest report generator."""

import logging
from datetime import datetime, timedelta
from pathlib import Path

from jinja2 import Environment, BaseLoader

from . import NormalisedThreat, ImpactRecord

log = logging.getLogger(__name__)

_DEFAULT_TEMPLATE = """\
# Threat Intelligence Digest — {{ date }}

## Summary

| Metric | Count |
|--------|-------|
| New threats | {{ new_threats | length }} |
| Critical | {{ critical_count }} |
| High | {{ high_count }} |
| Medium | {{ medium_count }} |
| Low | {{ low_count }} |
| Rules generated | {{ rules_generated }} |
| Rules expiring (7d) | {{ expiring_rules | length }} |
| Affected repos | {{ affected_repos | length }} |

---

{% if new_threats %}
## New Threats

{% for severity in ["critical", "high", "medium", "low"] %}
{% set group = threats_by_severity.get(severity, []) %}
{% if group %}
### {{ severity | upper }} ({{ group | length }})

{% for t in group %}
- **{{ t.threat_id }}** — {{ t.title }}
  - Ecosystem: {{ t.affected_ecosystem }}
  - Category: {{ t.category }}
  - Sources: {{ t.sources | join(", ") }}
  {% if t.affected_packages %}- Packages: {% for p in t.affected_packages %}{{ p.name }} ({{ p.versions }}){% if not loop.last %}, {% endif %}{% endfor %}{% endif %}

{% endfor %}
{% endif %}
{% endfor %}
{% else %}
## New Threats

No new threats in this period.
{% endif %}

---

{% if rule_changes %}
## Rule Changes

| Rule ID | Action | Category | Threat |
|---------|--------|----------|--------|
{% for rc in rule_changes %}| {{ rc.rule_id }} | {{ rc.action }} | {{ rc.category }} | {{ rc.threat_id }} |
{% endfor %}
{% else %}
## Rule Changes

No rule changes.
{% endif %}

---

{% if expiring_rules %}
## Expiring Rules (next 7 days)

| Rule ID | Expires | Category |
|---------|---------|----------|
{% for er in expiring_rules %}| {{ er.get("id", "?") }} | {{ er.get("expires_at", "?") }} | {{ er.get("category", "?") }} |
{% endfor %}
{% else %}
## Expiring Rules

No rules expiring in the next 7 days.
{% endif %}

---

{% if affected_repos %}
## Affected Indexed Repos

| Repo | Threat | Impact | Severity | Action |
|------|--------|--------|----------|--------|
{% for ir in affected_repos %}| {{ ir.affected_repo }} | {{ ir.threat_id }} | {{ ir.impact_type }} | {{ ir.severity }} | {{ ir.recommended_action }} |
{% endfor %}
{% else %}
## Affected Indexed Repos

No indexed repos affected.
{% endif %}

---

*Generated at {{ generated_at }} UTC*
"""


def generate_digest(
    threats: list[NormalisedThreat],
    impact_records: list[ImpactRecord],
    rule_changes: list[dict] | None = None,
    expiring_rules: list[dict] | None = None,
    rules_generated: int = 0,
    date: str | None = None,
    output_dir: str | Path = "digests",
    template_path: str | Path | None = None,
) -> str:
    """Generate a markdown threat digest report.

    Args:
        threats: New/updated normalised threats for this period.
        impact_records: Impact assessment results.
        rule_changes: List of dicts with rule_id, action, category, threat_id.
        expiring_rules: Rules expiring in the next 7 days.
        rules_generated: Count of newly generated rules.
        date: Report date string (YYYY-MM-DD). Defaults to today.
        output_dir: Directory to save the digest file.
        template_path: Optional path to a custom Jinja2 template.

    Returns:
        The rendered markdown string.
    """
    rule_changes = rule_changes or []
    expiring_rules = expiring_rules or []
    report_date = date or datetime.utcnow().strftime("%Y-%m-%d")

    # Group threats by severity
    threats_by_severity: dict[str, list[NormalisedThreat]] = {}
    for t in threats:
        sev = (t.severity or "medium").lower()
        threats_by_severity.setdefault(sev, []).append(t)

    severity_count = lambda s: len(threats_by_severity.get(s, []))  # noqa: E731

    context = {
        "date": report_date,
        "new_threats": threats,
        "threats_by_severity": threats_by_severity,
        "critical_count": severity_count("critical"),
        "high_count": severity_count("high"),
        "medium_count": severity_count("medium"),
        "low_count": severity_count("low"),
        "rules_generated": rules_generated,
        "rule_changes": rule_changes,
        "expiring_rules": expiring_rules,
        "affected_repos": impact_records,
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
    }

    # Load template
    template_str = _DEFAULT_TEMPLATE
    if template_path:
        tp = Path(template_path)
        if tp.exists():
            template_str = tp.read_text()
        else:
            log.warning("Custom template not found at %s, using default", tp)

    env = Environment(loader=BaseLoader(), autoescape=False)
    template = env.from_string(template_str)
    rendered = template.render(**context)

    # Save to file
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"digest-{report_date}.md"
    out_file.write_text(rendered)
    log.info("Digest saved to %s", out_file)

    return rendered


def load_digest(date: str, output_dir: str | Path = "digests") -> str | None:
    """Load a previously generated digest by date.

    Args:
        date: Date string in YYYY-MM-DD format.
        output_dir: Directory where digests are stored.

    Returns:
        The markdown content, or None if not found.
    """
    out_dir = Path(output_dir)
    out_file = out_dir / f"digest-{date}.md"
    if out_file.exists():
        return out_file.read_text()
    return None


def get_expiring_rules(rules: list[dict], within_days: int = 7) -> list[dict]:
    """Filter rules that expire within the given number of days.

    Each rule dict is expected to have an 'expires_at' key (ISO datetime string).
    """
    cutoff = datetime.utcnow() + timedelta(days=within_days)
    expiring: list[dict] = []
    for rule in rules:
        expires_str = rule.get("expires_at", "")
        if not expires_str:
            continue
        try:
            expires_at = datetime.fromisoformat(expires_str)
            if expires_at <= cutoff:
                expiring.append(rule)
        except (ValueError, TypeError):
            continue
    return expiring
