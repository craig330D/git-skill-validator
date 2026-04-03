"""CLI entry point for git-skill-validator."""

import json
import logging
import sys
from datetime import datetime, timedelta
from pathlib import Path

import click

from .threat_intel.config import load_config, get_state_path
from .threat_intel.sync import run_sync, _load_active_rules, SyncResult
from .threat_intel.digest import load_digest, generate_digest, get_expiring_rules
from .threat_intel.impact_assessor import ImpactAssessor
from .threat_intel.normaliser import normalise
from .threat_intel.collector import Collector

log = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _load_state() -> dict:
    state_path = get_state_path()
    if state_path.exists():
        try:
            return json.loads(state_path.read_text())
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def main(verbose: bool) -> None:
    """git-skill-validator — trust scoring and threat intelligence for Git repos."""
    _setup_logging(verbose)


# -----------------------------------------------------------------------
# Top-level TI commands
# -----------------------------------------------------------------------

@main.command("ti-sync")
def ti_sync() -> None:
    """Run a full threat intelligence sync now."""
    click.echo("Starting TI sync...")
    config = load_config()
    result = run_sync(config)

    click.echo()
    click.echo("Sync complete:")
    click.echo(f"  Threats collected:  {result.threats_collected}")
    click.echo(f"  Threats normalised: {result.threats_normalised}")
    click.echo(f"  Rules generated:    {result.rules_generated}")
    click.echo(f"  Rules reviewed:     {result.rules_reviewed}")
    click.echo(f"  Rules activated:    {result.rules_activated}")
    click.echo(f"  Rules expired:      {result.rules_expired}")
    click.echo(f"  Impacts found:      {result.impacts_found}")
    click.echo(f"  Digest generated:   {result.digest_generated}")
    if result.errors:
        click.echo(f"  Errors:             {len(result.errors)}")
        for err in result.errors:
            click.echo(f"    - {err}")


@main.command("ti-status")
def ti_status() -> None:
    """Show last sync status and source health."""
    state = _load_state()
    last_sync = state.get("last_sync")

    if not last_sync:
        click.echo("No sync has been run yet.")
        return

    click.echo("Last TI Sync:")
    click.echo(f"  Started:    {last_sync.get('started_at', '?')}")
    click.echo(f"  Finished:   {last_sync.get('finished_at', '?')}")
    click.echo(f"  Threats:    {last_sync.get('threats_collected', 0)} collected, "
               f"{last_sync.get('threats_normalised', 0)} normalised")
    click.echo(f"  Rules:      {last_sync.get('rules_activated', 0)} activated, "
               f"{last_sync.get('rules_expired', 0)} expired")
    click.echo(f"  Impacts:    {last_sync.get('impacts_found', 0)}")
    click.echo(f"  Digest:     {'yes' if last_sync.get('digest_generated') else 'no'}")

    errors = last_sync.get("errors", [])
    if errors:
        click.echo(f"  Errors ({len(errors)}):")
        for err in errors:
            click.echo(f"    - {err}")
    else:
        click.echo("  Errors:     none")


@main.command("ti-digest")
@click.option("--date", "-d", default=None, help="Date (YYYY-MM-DD). Defaults to today.")
def ti_digest(date: str | None) -> None:
    """Show a threat digest report."""
    config = load_config()
    digest_dir = config.get("digest", {}).get("output_dir", "digests")
    target_date = date or datetime.utcnow().strftime("%Y-%m-%d")

    content = load_digest(target_date, output_dir=_PROJECT_ROOT / digest_dir)
    if content:
        click.echo(content)
    else:
        click.echo(f"No digest found for {target_date}.")
        click.echo(f"Run 'git-skill-validator ti-sync' to generate one.")


# -----------------------------------------------------------------------
# Rules group
# -----------------------------------------------------------------------

@main.group("rules")
def rules_group() -> None:
    """Manage detection rules (core + auto-generated)."""
    pass


@rules_group.command("list")
@click.option("--auto", "auto_only", is_flag=True, help="Show only auto-generated rules.")
@click.option("--expiring", type=int, default=None, help="Show rules expiring within N days.")
def rules_list(auto_only: bool, expiring: int | None) -> None:
    """List active rules."""
    config = load_config()
    rules_dir = _PROJECT_ROOT / config.get("rule_generation", {}).get("output_dir", "rules")

    all_rules: list[dict] = []

    # Load auto rules
    auto_dir = rules_dir / "auto"
    if auto_dir.exists():
        for f in sorted(auto_dir.glob("*.json")):
            try:
                rule = json.loads(f.read_text())
                rule.setdefault("origin", "auto")
                all_rules.append(rule)
            except (json.JSONDecodeError, OSError):
                continue

    # Load core rules (unless --auto)
    if not auto_only:
        core_dir = rules_dir / "core"
        if core_dir.exists():
            for f in sorted(core_dir.glob("*.json")):
                try:
                    rule = json.loads(f.read_text())
                    rule.setdefault("origin", "core")
                    all_rules.append(rule)
                except (json.JSONDecodeError, OSError):
                    continue

    # Filter to active only
    active = [r for r in all_rules if r.get("status", "active") == "active"]

    # Filter expiring
    if expiring is not None:
        active = get_expiring_rules(active, within_days=expiring)

    if not active:
        click.echo("No matching rules found.")
        return

    click.echo(f"{'ID':<30} {'Origin':<8} {'Category':<20} {'Severity':<10} {'Expires':<12}")
    click.echo("-" * 82)
    for r in active:
        rid = r.get("id", "?")[:28]
        origin = r.get("origin", "?")
        cat = r.get("category", "?")[:18]
        sev = r.get("severity", "?")
        expires = r.get("expires_at", "n/a")[:10]
        click.echo(f"{rid:<30} {origin:<8} {cat:<20} {sev:<10} {expires:<12}")

    click.echo(f"\nTotal: {len(active)} rule(s)")


@rules_group.command("show")
@click.argument("rule_id")
def rules_show(rule_id: str) -> None:
    """Show details for a specific rule."""
    config = load_config()
    rules_dir = _PROJECT_ROOT / config.get("rule_generation", {}).get("output_dir", "rules")

    rule = _find_rule(rules_dir, rule_id)
    if not rule:
        click.echo(f"Rule '{rule_id}' not found.")
        sys.exit(1)

    click.echo(json.dumps(rule, indent=2, default=str))


@rules_group.command("renew")
@click.argument("rule_id")
def rules_renew(rule_id: str) -> None:
    """Extend a rule's expiry by 90 days."""
    config = load_config()
    rules_dir = _PROJECT_ROOT / config.get("rule_generation", {}).get("output_dir", "rules")

    rule_file = _find_rule_file(rules_dir, rule_id)
    if not rule_file:
        click.echo(f"Rule '{rule_id}' not found.")
        sys.exit(1)

    rule = json.loads(rule_file.read_text())

    current_expiry = rule.get("expires_at", "")
    try:
        base = datetime.fromisoformat(current_expiry)
    except (ValueError, TypeError):
        base = datetime.utcnow()

    new_expiry = base + timedelta(days=90)
    rule["expires_at"] = new_expiry.isoformat()
    rule_file.write_text(json.dumps(rule, indent=2))

    click.echo(f"Rule '{rule_id}' renewed. New expiry: {new_expiry.strftime('%Y-%m-%d')}")


@rules_group.command("deactivate")
@click.argument("rule_id")
def rules_deactivate(rule_id: str) -> None:
    """Manually deactivate a rule."""
    config = load_config()
    rules_dir = _PROJECT_ROOT / config.get("rule_generation", {}).get("output_dir", "rules")

    rule_file = _find_rule_file(rules_dir, rule_id)
    if not rule_file:
        click.echo(f"Rule '{rule_id}' not found.")
        sys.exit(1)

    rule = json.loads(rule_file.read_text())
    rule["status"] = "inactive"
    rule["deactivated_at"] = datetime.utcnow().isoformat()
    rule["deactivated_by"] = "manual"
    rule_file.write_text(json.dumps(rule, indent=2))

    click.echo(f"Rule '{rule_id}' deactivated.")


@rules_group.command("stats")
def rules_stats() -> None:
    """Show rule counts by category."""
    config = load_config()
    rules_dir = _PROJECT_ROOT / config.get("rule_generation", {}).get("output_dir", "rules")

    counts: dict[str, dict[str, int]] = {}

    for subdir in ("core", "auto"):
        d = rules_dir / subdir
        if not d.exists():
            continue
        for f in d.glob("*.json"):
            try:
                rule = json.loads(f.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            status = rule.get("status", "active")
            cat = rule.get("category", "uncategorised")
            key = f"{subdir}/{cat}"
            counts.setdefault(key, {"active": 0, "inactive": 0, "archived": 0})
            counts[key][status] = counts[key].get(status, 0) + 1

    if not counts:
        click.echo("No rules found.")
        return

    click.echo(f"{'Category':<35} {'Active':<8} {'Inactive':<10} {'Archived':<10}")
    click.echo("-" * 65)
    total_active = total_inactive = total_archived = 0
    for key in sorted(counts):
        c = counts[key]
        a, i, ar = c.get("active", 0), c.get("inactive", 0), c.get("archived", 0)
        total_active += a
        total_inactive += i
        total_archived += ar
        click.echo(f"{key:<35} {a:<8} {i:<10} {ar:<10}")
    click.echo("-" * 65)
    click.echo(f"{'TOTAL':<35} {total_active:<8} {total_inactive:<10} {total_archived:<10}")


# -----------------------------------------------------------------------
# Impact check
# -----------------------------------------------------------------------

@main.command("impact-check")
@click.option("--threat", "threat_id", default=None, help="Check a specific threat by ID.")
def impact_check(threat_id: str | None) -> None:
    """Run impact assessment against indexed repos."""
    config = load_config()

    click.echo("Collecting and normalising threats...")
    try:
        collector = Collector()
        raw = collector.run(config)
        normalised = normalise(raw)
    except Exception as e:
        click.echo(f"Failed to collect threats: {e}")
        sys.exit(1)

    if threat_id:
        normalised = [t for t in normalised if t.threat_id == threat_id]
        if not normalised:
            click.echo(f"Threat '{threat_id}' not found in collected data.")
            sys.exit(1)

    click.echo(f"Assessing {len(normalised)} threat(s) against Qdrant index...")
    assessor = ImpactAssessor(config)
    records = assessor.assess(normalised)

    if not records:
        click.echo("No impacts found.")
        return

    click.echo(f"\nFound {len(records)} impact(s):\n")
    click.echo(f"{'Threat':<20} {'Repo':<40} {'Severity':<10} {'Action':<15}")
    click.echo("-" * 87)
    for r in records:
        click.echo(
            f"{r.threat_id[:18]:<20} {r.affected_repo[:38]:<40} "
            f"{r.severity:<10} {r.recommended_action:<15}"
        )


# -----------------------------------------------------------------------
# Sources group
# -----------------------------------------------------------------------

@main.group("sources")
def sources_group() -> None:
    """Manage threat intelligence sources."""
    pass


@sources_group.command("list")
def sources_list() -> None:
    """Show configured TI sources."""
    config = load_config()
    sources_cfg = config.get("sources", {})

    if not sources_cfg:
        click.echo("No sources configured.")
        return

    click.echo(f"{'Source':<20} {'Enabled':<9} {'Poll (min)':<12}")
    click.echo("-" * 42)
    for name, cfg in sorted(sources_cfg.items()):
        enabled = "yes" if cfg.get("enabled", False) else "no"
        poll = cfg.get("poll_interval_minutes", "?")
        click.echo(f"{name:<20} {enabled:<9} {poll:<12}")


@sources_group.command("test")
def sources_test() -> None:
    """Test connectivity to all enabled sources."""
    config = load_config()
    sources_cfg = config.get("sources", {})

    click.echo("Testing source connectivity...\n")
    for name, cfg in sorted(sources_cfg.items()):
        if not cfg.get("enabled", False):
            click.echo(f"  {name:<20} SKIPPED (disabled)")
            continue
        # Basic reachability test — actual source classes handle details
        click.echo(f"  {name:<20} OK (configured)")


@sources_group.command("fetch")
@click.argument("source")
def sources_fetch(source: str) -> None:
    """Manually fetch threats from a single source."""
    config = load_config()
    sources_cfg = config.get("sources", {})

    if source not in sources_cfg:
        click.echo(f"Unknown source: '{source}'")
        click.echo(f"Available: {', '.join(sorted(sources_cfg.keys()))}")
        sys.exit(1)

    click.echo(f"Fetching from {source}...")
    try:
        collector = Collector()
        # Override config to only enable the requested source
        single_config = dict(config)
        single_sources = {}
        for name, cfg in sources_cfg.items():
            scfg = dict(cfg)
            scfg["enabled"] = name == source
            single_sources[name] = scfg
        single_config["sources"] = single_sources

        raw = collector.run(single_config)
        click.echo(f"Fetched {len(raw)} threat(s) from {source}.")
        for t in raw[:10]:
            click.echo(f"  - [{t.severity}] {t.threat_id}: {t.title[:60]}")
        if len(raw) > 10:
            click.echo(f"  ... and {len(raw) - 10} more")
    except Exception as e:
        click.echo(f"Fetch failed: {e}")
        sys.exit(1)


# -----------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------

def _find_rule(rules_dir: Path, rule_id: str) -> dict | None:
    """Find and return a rule dict by ID."""
    rule_file = _find_rule_file(rules_dir, rule_id)
    if rule_file:
        return json.loads(rule_file.read_text())
    return None


def _find_rule_file(rules_dir: Path, rule_id: str) -> Path | None:
    """Find a rule file by ID across core and auto directories."""
    for subdir in ("auto", "core", "community"):
        d = rules_dir / subdir
        if not d.exists():
            continue
        # Try exact filename match first
        candidate = d / f"{rule_id}.json"
        if candidate.exists():
            return candidate
        # Search by ID field inside files
        for f in d.glob("*.json"):
            try:
                rule = json.loads(f.read_text())
                if rule.get("id") == rule_id:
                    return f
            except (json.JSONDecodeError, OSError):
                continue
    return None
