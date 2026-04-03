"""Threat intelligence configuration loader."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_CONFIG_PATH = _PROJECT_ROOT / "config.yaml"
_STATE_DIR = Path.home() / ".git-skill-validator"


def _resolve_env(key: str) -> str:
    """Resolve a config value from env var or _FILE variant.

    Checks:
      1. The env var itself (e.g. GITHUB_PAT)
      2. The _FILE variant (e.g. GITHUB_PAT_FILE) — reads the file contents
      3. Returns empty string if neither is set
    """
    value = os.environ.get(key, "")
    if value:
        return value

    file_path = os.environ.get(f"{key}_FILE", "")
    if file_path:
        try:
            return Path(file_path).read_text().strip()
        except OSError:
            log.warning("Could not read secret file for %s from %s", key, file_path)

    return ""


def load_config(path: str | Path | None = None) -> dict:
    """Load and return the full config.yaml as a dict.

    Environment variables are resolved for known secret keys.
    """
    config_path = Path(path) if path else _DEFAULT_CONFIG_PATH

    if not config_path.exists():
        log.warning("Config file not found at %s, using defaults", config_path)
        return {}

    with open(config_path) as f:
        cfg = yaml.safe_load(f) or {}

    # Inject resolved secrets into the config dict
    secrets = cfg.setdefault("secrets", {})
    secrets["github_pat"] = _resolve_env("GITHUB_PAT")
    secrets["nvd_api_key"] = _resolve_env("NVD_API_KEY")
    secrets["snyk_api_key"] = _resolve_env("SNYK_API_KEY")
    secrets["anthropic_api_key"] = _resolve_env("ANTHROPIC_API_KEY")

    return cfg


def get_state_path() -> Path:
    """Return path to persistent state file (~/.git-skill-validator/state.json)."""
    _STATE_DIR.mkdir(parents=True, exist_ok=True)
    return _STATE_DIR / "state.json"


def get_threat_data_dir() -> Path:
    """Return path to local threat data cache directory."""
    data_dir = _PROJECT_ROOT / "threat_data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir
