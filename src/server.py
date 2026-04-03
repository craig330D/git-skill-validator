"""FastAPI server for git-skill-validator."""

import json
import logging
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel

from .threat_intel.config import load_config, get_state_path
from .threat_intel.sync import run_sync, _load_active_rules, SyncResult
from .threat_intel.digest import load_digest, get_expiring_rules
from .threat_intel.impact_assessor import ImpactAssessor
from .threat_intel.normaliser import normalise
from .threat_intel.collector import ThreatCollector

log = logging.getLogger(__name__)

app = FastAPI(
    title="git-skill-validator",
    description="Trust scoring and threat intelligence for Git repos",
    version="0.1.0",
)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_sync_in_progress = False
_last_sync_result: SyncResult | None = None


# -----------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------

def _load_state() -> dict:
    state_path = get_state_path()
    if state_path.exists():
        try:
            return json.loads(state_path.read_text())
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _get_rules_dir(config: dict | None = None) -> Path:
    if config is None:
        config = load_config()
    return _PROJECT_ROOT / config.get("rule_generation", {}).get("output_dir", "rules")


def _get_digest_dir(config: dict | None = None) -> Path:
    if config is None:
        config = load_config()
    return _PROJECT_ROOT / config.get("digest", {}).get("output_dir", "digests")


def _find_rule(rules_dir: Path, rule_id: str) -> tuple[dict | None, Path | None]:
    """Find a rule by ID. Returns (rule_dict, file_path) or (None, None)."""
    for subdir in ("auto", "core", "community"):
        d = rules_dir / subdir
        if not d.exists():
            continue
        candidate = d / f"{rule_id}.json"
        if candidate.exists():
            return json.loads(candidate.read_text()), candidate
        for f in d.glob("*.json"):
            try:
                rule = json.loads(f.read_text())
                if rule.get("id") == rule_id:
                    return rule, f
            except (json.JSONDecodeError, OSError):
                continue
    return None, None


def _all_rules(rules_dir: Path) -> list[dict]:
    """Load all rules from all subdirectories."""
    rules: list[dict] = []
    for subdir in ("core", "auto", "community"):
        d = rules_dir / subdir
        if not d.exists():
            continue
        for f in sorted(d.glob("*.json")):
            try:
                rule = json.loads(f.read_text())
                rule.setdefault("origin", subdir)
                rules.append(rule)
            except (json.JSONDecodeError, OSError):
                continue
    return rules


# -----------------------------------------------------------------------
# Background sync task
# -----------------------------------------------------------------------

def _run_sync_background() -> None:
    global _sync_in_progress, _last_sync_result
    try:
        _sync_in_progress = True
        config = load_config()
        _last_sync_result = run_sync(config)
    except Exception:
        log.exception("Background sync failed")
    finally:
        _sync_in_progress = False


# -----------------------------------------------------------------------
# Pydantic models
# -----------------------------------------------------------------------

class SyncStatusResponse(BaseModel):
    in_progress: bool = False
    last_sync: dict | None = None


class RuleStatsResponse(BaseModel):
    total: int = 0
    active: int = 0
    inactive: int = 0
    archived: int = 0
    by_category: dict[str, int] = {}
    by_origin: dict[str, int] = {}


class ImpactCheckRequest(BaseModel):
    threat_id: str | None = None


class ImpactCheckResponse(BaseModel):
    impacts: list[dict] = []
    count: int = 0


# -----------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------

@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "git-skill-validator", "version": "0.1.0"}


@app.post("/ti/sync")
def ti_sync(background_tasks: BackgroundTasks) -> dict:
    """Trigger a TI sync as a background task."""
    if _sync_in_progress:
        return {"status": "already_running", "message": "A sync is already in progress."}

    background_tasks.add_task(_run_sync_background)
    return {"status": "started", "message": "TI sync started in background."}


@app.get("/ti/status")
def ti_status() -> SyncStatusResponse:
    """Return last sync status."""
    state = _load_state()
    return SyncStatusResponse(
        in_progress=_sync_in_progress,
        last_sync=state.get("last_sync"),
    )


@app.get("/ti/digest")
def ti_digest_today() -> dict:
    """Return today's digest."""
    config = load_config()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    content = load_digest(today, output_dir=_get_digest_dir(config))
    if not content:
        raise HTTPException(status_code=404, detail=f"No digest for {today}")
    return {"date": today, "content": content}


@app.get("/ti/digest/{date}")
def ti_digest_by_date(date: str) -> dict:
    """Return digest for a specific date."""
    config = load_config()
    content = load_digest(date, output_dir=_get_digest_dir(config))
    if not content:
        raise HTTPException(status_code=404, detail=f"No digest for {date}")
    return {"date": date, "content": content}


@app.get("/rules")
def list_rules() -> list[dict]:
    """List all active rules."""
    rules_dir = _get_rules_dir()
    all_r = _all_rules(rules_dir)
    return [r for r in all_r if r.get("status", "active") == "active"]


@app.get("/rules/stats")
def rules_stats() -> RuleStatsResponse:
    """Return rule statistics."""
    rules_dir = _get_rules_dir()
    all_r = _all_rules(rules_dir)

    resp = RuleStatsResponse(total=len(all_r))
    by_category: dict[str, int] = {}
    by_origin: dict[str, int] = {}

    for r in all_r:
        status = r.get("status", "active")
        if status == "active":
            resp.active += 1
        elif status == "inactive":
            resp.inactive += 1
        elif status == "archived":
            resp.archived += 1

        cat = r.get("category", "uncategorised")
        by_category[cat] = by_category.get(cat, 0) + 1

        origin = r.get("origin", "unknown")
        by_origin[origin] = by_origin.get(origin, 0) + 1

    resp.by_category = by_category
    resp.by_origin = by_origin
    return resp


@app.get("/rules/{rule_id}")
def get_rule(rule_id: str) -> dict:
    """Get a specific rule by ID."""
    rules_dir = _get_rules_dir()
    rule, _ = _find_rule(rules_dir, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")
    return rule


@app.post("/rules/{rule_id}/renew")
def renew_rule(rule_id: str) -> dict:
    """Extend a rule's expiry by 90 days."""
    rules_dir = _get_rules_dir()
    rule, rule_path = _find_rule(rules_dir, rule_id)
    if not rule or not rule_path:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")

    current_expiry = rule.get("expires_at", "")
    try:
        base = datetime.fromisoformat(current_expiry)
    except (ValueError, TypeError):
        base = datetime.utcnow()

    new_expiry = base + timedelta(days=90)
    rule["expires_at"] = new_expiry.isoformat()
    rule_path.write_text(json.dumps(rule, indent=2))

    return {
        "rule_id": rule_id,
        "new_expires_at": new_expiry.isoformat(),
        "message": "Rule renewed for 90 days.",
    }


@app.post("/rules/{rule_id}/deactivate")
def deactivate_rule(rule_id: str) -> dict:
    """Deactivate a rule."""
    rules_dir = _get_rules_dir()
    rule, rule_path = _find_rule(rules_dir, rule_id)
    if not rule or not rule_path:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")

    rule["status"] = "inactive"
    rule["deactivated_at"] = datetime.utcnow().isoformat()
    rule["deactivated_by"] = "api"
    rule_path.write_text(json.dumps(rule, indent=2))

    return {"rule_id": rule_id, "status": "inactive", "message": "Rule deactivated."}


@app.post("/impact/check")
def impact_check(req: ImpactCheckRequest) -> ImpactCheckResponse:
    """Run impact assessment."""
    config = load_config()

    try:
        collector = ThreatCollector(config)
        raw = collector.collect()
        normalised = normalise(raw)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to collect threats: {e}")

    if req.threat_id:
        normalised = [t for t in normalised if t.threat_id == req.threat_id]
        if not normalised:
            raise HTTPException(status_code=404, detail=f"Threat '{req.threat_id}' not found")

    assessor = ImpactAssessor(config)
    records = assessor.assess(normalised)

    impact_dicts = [
        {
            "threat_id": r.threat_id,
            "affected_repo": r.affected_repo,
            "impact_type": r.impact_type,
            "severity": r.severity,
            "recommended_action": r.recommended_action,
            "detail": r.detail,
            "assessed_at": r.assessed_at.isoformat(),
        }
        for r in records
    ]

    return ImpactCheckResponse(impacts=impact_dicts, count=len(impact_dicts))


@app.get("/sources")
def list_sources() -> list[dict]:
    """List configured TI sources."""
    config = load_config()
    sources_cfg = config.get("sources", {})
    return [
        {
            "name": name,
            "enabled": cfg.get("enabled", False),
            "poll_interval_minutes": cfg.get("poll_interval_minutes"),
        }
        for name, cfg in sorted(sources_cfg.items())
    ]


# -----------------------------------------------------------------------
# Entry point
# -----------------------------------------------------------------------

def start() -> None:
    """Start the server via uvicorn."""
    import uvicorn

    config = load_config()
    host = config.get("server", {}).get("host", "0.0.0.0")
    port = 8421
    reload = config.get("server", {}).get("reload", False)

    uvicorn.run(
        "src.server:app",
        host=host,
        port=port,
        reload=reload,
    )


if __name__ == "__main__":
    start()
