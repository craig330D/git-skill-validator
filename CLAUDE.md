# git-skill-validator

Automated trust scoring and validation system for Git repositories. Indexes repos, computes skill/trust vectors, monitors threat intelligence feeds, and generates security rules.

## Branch

Development branch: `development`

## Key paths

- `src/threat_intel/` — threat intelligence module (data models, source collectors, normaliser, impact assessor)
- `src/threat_intel/sources/` — individual TI source collectors (OSV, GitHub Advisory, PyPI, npm, NVD, Snyk, etc.)
- `src/threat_intel/config.py` — TI config loader
- `rules/` — generated detection rules (YARA, Semgrep)
- `digests/` — generated threat digest reports
- `config.yaml` — main configuration file
- `tests/` — test suite

## Rules

- NEVER hardcode API keys or secrets. All credentials come from environment variables or `_FILE` variants pointing to secret files.
- Source collectors implement the `ThreatSource` ABC from `src/threat_intel/sources/__init__.py`.
- All threat data uses the shared dataclasses in `src/threat_intel/__init__.py` (RawThreat, NormalisedThreat, AffectedPackage, ImpactRecord).
