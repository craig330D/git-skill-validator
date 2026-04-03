"""TI sync orchestrator — full collect-normalise-generate-review-activate pipeline."""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .config import load_config, get_state_path
from .collector import ThreatCollector
from .normaliser import normalise
from .rule_generator import generate_rules
from .rule_reviewer import review_rule, _get_api_key
from .impact_assessor import ImpactAssessor
from .digest import generate_digest, get_expiring_rules
from . import NormalisedThreat, ImpactRecord

log = logging.getLogger(__name__)


@dataclass
class SyncResult:
    """Summary of a TI sync run."""
    started_at: datetime = field(default_factory=datetime.utcnow)
    finished_at: datetime | None = None
    threats_collected: int = 0
    threats_normalised: int = 0
    rules_generated: int = 0
    rules_reviewed: int = 0
    rules_activated: int = 0
    rules_expired: int = 0
    impacts_found: int = 0
    digest_generated: bool = False
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "threats_collected": self.threats_collected,
            "threats_normalised": self.threats_normalised,
            "rules_generated": self.rules_generated,
            "rules_reviewed": self.rules_reviewed,
            "rules_activated": self.rules_activated,
            "rules_expired": self.rules_expired,
            "impacts_found": self.impacts_found,
            "digest_generated": self.digest_generated,
            "errors": self.errors,
        }


def _load_state() -> dict:
    """Load persistent state from state.json."""
    state_path = get_state_path()
    if state_path.exists():
        try:
            return json.loads(state_path.read_text())
        except (json.JSONDecodeError, OSError):
            log.warning("Could not read state file, starting fresh")
    return {}


def _save_state(state: dict) -> None:
    """Persist state to state.json."""
    state_path = get_state_path()
    state_path.write_text(json.dumps(state, indent=2, default=str))


def _load_active_rules(rules_dir: Path) -> list[dict]:
    """Load all active rule files from the rules directory."""
    rules: list[dict] = []
    auto_dir = rules_dir / "auto"
    if not auto_dir.exists():
        return rules

    for rule_file in auto_dir.glob("*.json"):
        try:
            rule = json.loads(rule_file.read_text())
            if rule.get("status") == "active":
                rules.append(rule)
        except (json.JSONDecodeError, OSError):
            log.warning("Could not read rule file %s", rule_file)

    return rules


def _expire_rules(rules_dir: Path) -> tuple[int, list[dict]]:
    """Expire auto rules past their expires_at date.

    Moves them to archived status (updates in place, does not delete).
    Returns (count_expired, list of expiry change records).
    """
    auto_dir = rules_dir / "auto"
    if not auto_dir.exists():
        return 0, []

    now = datetime.utcnow()
    expired_count = 0
    changes: list[dict] = []

    for rule_file in auto_dir.glob("*.json"):
        try:
            rule = json.loads(rule_file.read_text())
        except (json.JSONDecodeError, OSError):
            continue

        if rule.get("status") != "active":
            continue

        expires_str = rule.get("expires_at", "")
        if not expires_str:
            continue

        try:
            expires_at = datetime.fromisoformat(expires_str)
        except (ValueError, TypeError):
            continue

        if expires_at <= now:
            rule["status"] = "archived"
            rule["archived_at"] = now.isoformat()
            rule["archive_reason"] = "expired"
            rule_file.write_text(json.dumps(rule, indent=2))
            expired_count += 1
            changes.append({
                "rule_id": rule.get("id", rule_file.stem),
                "action": "expired",
                "category": rule.get("category", ""),
                "threat_id": rule.get("threat_id", ""),
            })
            log.info("Expired rule %s", rule.get("id", rule_file.stem))

    return expired_count, changes


def _activate_rule(rule: dict, rules_dir: Path) -> None:
    """Save an activated rule to the auto rules directory."""
    auto_dir = rules_dir / "auto"
    auto_dir.mkdir(parents=True, exist_ok=True)

    rule_id = rule.get("id", f"rule-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}")
    rule["status"] = "active"
    rule["activated_at"] = datetime.utcnow().isoformat()

    out_file = auto_dir / f"{rule_id}.json"
    out_file.write_text(json.dumps(rule, indent=2))


def run_sync(config: dict | None = None) -> SyncResult:
    """Execute the full TI sync pipeline.

    Steps:
      1. Collect raw threats from all enabled sources
      2. Normalise and deduplicate
      3. Generate candidate rules
      4. LLM review each candidate
      5. Activate approved rules
      6. Expire old auto rules past their expiry date
      7. Run impact assessment against Qdrant
      8. Generate daily digest
      9. Save state
    """
    if config is None:
        config = load_config()

    result = SyncResult()
    state = _load_state()
    rule_changes: list[dict] = []

    project_root = Path(__file__).resolve().parent.parent.parent
    rules_dir = project_root / config.get("rule_generation", {}).get("output_dir", "rules")
    digest_dir = project_root / config.get("digest", {}).get("output_dir", "digests")

    # ---- Step 1: Collect ----
    log.info("Step 1/9: Collecting threats from enabled sources")
    try:
        collector = ThreatCollector(config)
        raw_threats = collector.collect()
        result.threats_collected = len(raw_threats)
        log.info("Collected %d raw threats", len(raw_threats))
    except Exception as e:
        msg = f"Collection failed: {e}"
        log.exception(msg)
        result.errors.append(msg)
        raw_threats = []

    # ---- Step 2: Normalise ----
    log.info("Step 2/9: Normalising threats")
    try:
        normalised = normalise(raw_threats)
        result.threats_normalised = len(normalised)
        log.info("Normalised to %d threats", len(normalised))
    except Exception as e:
        msg = f"Normalisation failed: {e}"
        log.exception(msg)
        result.errors.append(msg)
        normalised = []

    # ---- Step 3: Generate rules ----
    log.info("Step 3/9: Generating candidate rules")
    candidate_rules: list[dict] = []
    try:
        max_per_day = config.get("rule_generation", {}).get("max_new_rules_per_day", 50)
        candidate_rules = generate_rules(normalised, max_per_day=max_per_day)
        result.rules_generated = len(candidate_rules)
        log.info("Generated %d candidate rules", len(candidate_rules))
    except Exception as e:
        msg = f"Rule generation failed: {e}"
        log.exception(msg)
        result.errors.append(msg)

    # ---- Step 4: LLM review ----
    log.info("Step 4/9: Reviewing candidate rules")
    reviewed_rules: list[dict] = []
    try:
        api_key = _get_api_key()
        if not api_key:
            log.warning("No Anthropic API key — skipping LLM review, activating all rules")
            reviewed_rules = candidate_rules
            result.rules_reviewed = len(candidate_rules)
        else:
            for rule in candidate_rules:
                activated_rule, review = review_rule(rule, api_key)
                result.rules_reviewed += 1
                if activated_rule is not None:
                    reviewed_rules.append(activated_rule)

        log.info(
            "Review complete: %d/%d approved",
            len(reviewed_rules),
            len(candidate_rules),
        )
    except Exception as e:
        msg = f"Rule review failed: {e}"
        log.exception(msg)
        result.errors.append(msg)

    # ---- Step 5: Activate approved rules ----
    log.info("Step 5/9: Activating approved rules")
    for rule in reviewed_rules:
        try:
            _activate_rule(rule, rules_dir)
            result.rules_activated += 1
            rule_changes.append({
                "rule_id": rule.get("id", "?"),
                "action": "activated",
                "category": rule.get("category", ""),
                "threat_id": rule.get("threat_id", ""),
            })
        except Exception as e:
            msg = f"Failed to activate rule {rule.get('id', '?')}: {e}"
            log.exception(msg)
            result.errors.append(msg)
    log.info("Activated %d rules", result.rules_activated)

    # ---- Step 6: Expire old rules ----
    log.info("Step 6/9: Expiring old rules")
    try:
        expired_count, expiry_changes = _expire_rules(rules_dir)
        result.rules_expired = expired_count
        rule_changes.extend(expiry_changes)
        log.info("Expired %d rules", expired_count)
    except Exception as e:
        msg = f"Rule expiry failed: {e}"
        log.exception(msg)
        result.errors.append(msg)

    # ---- Step 7: Impact assessment ----
    log.info("Step 7/9: Running impact assessment")
    impact_records: list[ImpactRecord] = []
    try:
        if config.get("impact_assessment", {}).get("enabled", True):
            assessor = ImpactAssessor(config)
            impact_records = assessor.assess(normalised)
            result.impacts_found = len(impact_records)
            log.info("Found %d impacts", len(impact_records))
        else:
            log.info("Impact assessment disabled, skipping")
    except Exception as e:
        msg = f"Impact assessment failed: {e}"
        log.exception(msg)
        result.errors.append(msg)

    # ---- Step 8: Generate digest ----
    log.info("Step 8/9: Generating digest")
    try:
        if config.get("digest", {}).get("enabled", True):
            all_active = _load_active_rules(rules_dir)
            expiring_rules = get_expiring_rules(all_active, within_days=7)

            generate_digest(
                threats=normalised,
                impact_records=impact_records,
                rule_changes=rule_changes,
                expiring_rules=expiring_rules,
                rules_generated=result.rules_generated,
                output_dir=str(digest_dir),
            )
            result.digest_generated = True
            log.info("Digest generated")
        else:
            log.info("Digest generation disabled, skipping")
    except Exception as e:
        msg = f"Digest generation failed: {e}"
        log.exception(msg)
        result.errors.append(msg)

    # ---- Step 9: Save state ----
    log.info("Step 9/9: Saving state")
    result.finished_at = datetime.utcnow()
    try:
        state["last_sync"] = result.to_dict()
        state["last_sync_at"] = result.finished_at.isoformat()
        _save_state(state)
        log.info("State saved")
    except Exception as e:
        msg = f"State save failed: {e}"
        log.exception(msg)
        result.errors.append(msg)

    log.info(
        "Sync complete: %d collected, %d normalised, %d rules activated, "
        "%d expired, %d impacts, %d errors",
        result.threats_collected,
        result.threats_normalised,
        result.rules_activated,
        result.rules_expired,
        result.impacts_found,
        len(result.errors),
    )

    return result
