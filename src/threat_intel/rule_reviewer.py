"""LLM review of auto-generated detection rules using Claude API.

Evaluates each rule for validity, breadth, and false-positive risk before activation.
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_AUTO_RULES_DIR = _PROJECT_ROOT / "rules" / "auto"
_REVIEW_LOG_DIR = _PROJECT_ROOT / "rules" / "review_logs"

_MODEL = "claude-sonnet-4-20250514"
_MAX_REVIEW_ITERATIONS = 2

# Verdicts that allow a rule to go live
_ACTIVATE_ACTIONS = {"activate", "modify_and_activate"}

_REVIEW_PROMPT = """\
You are a security rule reviewer for a Git repository trust-scoring system.

Evaluate the following auto-generated detection rule and respond with a JSON object.

Rule:
```yaml
{rule_yaml}
```

Context: This rule was generated from threat intelligence feed data. It will be used \
to scan Git repositories for malicious packages, vulnerable dependencies, attack \
patterns, and suspicious code.

Evaluate the rule and respond with ONLY a JSON object (no markdown, no explanation \
outside the JSON) with these fields:

- "verdict": one of "valid", "overly_broad", "insufficient", "duplicate", "invalid"
- "confidence": float 0.0-1.0 indicating your confidence in the verdict
- "reasoning": brief explanation of your assessment
- "suggested_modifications": list of specific changes to improve the rule (empty list if none)
- "false_positive_estimate": one of "very_low", "low", "medium", "high", "very_high"
- "recommended_action": one of "activate", "modify_and_activate", "reject", "needs_human_review"
"""


def _get_api_key() -> str:
    """Resolve Anthropic API key from environment."""
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if key:
        return key

    file_path = os.environ.get("ANTHROPIC_API_KEY_FILE", "")
    if file_path:
        try:
            return Path(file_path).read_text().strip()
        except OSError:
            log.warning("Could not read API key from %s", file_path)

    return ""


def _call_claude(rule_yaml: str, api_key: str) -> dict:
    """Call Claude API to review a rule. Returns parsed response dict."""
    import anthropic

    client = anthropic.Anthropic(api_key=api_key)

    prompt = _REVIEW_PROMPT.format(rule_yaml=rule_yaml)

    message = client.messages.create(
        model=_MODEL,
        max_tokens=1024,
        messages=[{"role": "user", "content": prompt}],
    )

    response_text = message.content[0].text.strip()

    # Parse JSON from response — handle possible markdown wrapping
    if response_text.startswith("```"):
        lines = response_text.split("\n")
        # Strip first and last lines (``` markers)
        json_lines = []
        in_block = False
        for line in lines:
            if line.startswith("```") and not in_block:
                in_block = True
                continue
            if line.startswith("```") and in_block:
                break
            if in_block:
                json_lines.append(line)
        response_text = "\n".join(json_lines)

    return json.loads(response_text)


def _apply_modifications(rule: dict, modifications: list[str]) -> dict:
    """Apply suggested modifications to a rule.

    This creates a modified copy with adjustments noted in the description.
    Actual pattern/detection modifications require human review, so we append
    the suggestions to the description for transparency.
    """
    modified = dict(rule)
    mod_notes = "; ".join(modifications)
    modified["description"] = (
        f"{rule.get('description', '')} [LLM modifications applied: {mod_notes}]"
    )
    return modified


def _log_review(rule_id: str, iteration: int, review: dict, activated: bool) -> None:
    """Write review result to the review log directory."""
    _REVIEW_LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_entry = {
        "rule_id": rule_id,
        "iteration": iteration,
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "verdict": review.get("verdict"),
        "confidence": review.get("confidence"),
        "reasoning": review.get("reasoning"),
        "false_positive_estimate": review.get("false_positive_estimate"),
        "recommended_action": review.get("recommended_action"),
        "suggested_modifications": review.get("suggested_modifications", []),
        "activated": activated,
    }

    log_file = _REVIEW_LOG_DIR / f"{rule_id}.json"
    with open(log_file, "w") as f:
        json.dump(log_entry, f, indent=2)


def review_rule(rule: dict, api_key: str) -> tuple[dict | None, dict]:
    """Review a single rule through the LLM pipeline.

    Returns:
        (activated_rule_or_None, review_result_dict)

    If the rule is approved (possibly after modification), returns the final rule.
    If rejected, returns None as the first element.
    """
    current_rule = dict(rule)

    for iteration in range(1, _MAX_REVIEW_ITERATIONS + 1):
        rule_yaml = yaml.dump(current_rule, default_flow_style=False, sort_keys=False)

        try:
            review = _call_claude(rule_yaml, api_key)
        except Exception:
            log.exception("Claude API call failed for rule %s", rule.get("id"))
            return None, {"error": "API call failed", "rule_id": rule.get("id")}

        recommended = review.get("recommended_action", "reject")
        rule_id = current_rule.get("id", "unknown")

        if recommended == "activate":
            current_rule["llm_reviewed"] = True
            current_rule["llm_verdict"] = review.get("verdict")
            current_rule["llm_confidence"] = review.get("confidence")
            _log_review(rule_id, iteration, review, activated=True)
            log.info("Rule %s approved on iteration %d.", rule_id, iteration)
            return current_rule, review

        if recommended == "modify_and_activate":
            modifications = review.get("suggested_modifications", [])
            if modifications and iteration < _MAX_REVIEW_ITERATIONS:
                current_rule = _apply_modifications(current_rule, modifications)
                log.info(
                    "Rule %s needs modifications, re-reviewing (iteration %d).",
                    rule_id,
                    iteration,
                )
                continue
            # Final iteration or no modifications — activate as-is
            current_rule["llm_reviewed"] = True
            current_rule["llm_verdict"] = review.get("verdict")
            current_rule["llm_confidence"] = review.get("confidence")
            _log_review(rule_id, iteration, review, activated=True)
            log.info("Rule %s activated with modifications on iteration %d.", rule_id, iteration)
            return current_rule, review

        # Rejected or needs_human_review
        _log_review(rule_id, iteration, review, activated=False)
        log.info(
            "Rule %s rejected (%s): %s",
            rule_id,
            recommended,
            review.get("reasoning", "no reason"),
        )
        return None, review

    # Exhausted iterations without clear decision
    _log_review(rule.get("id", "unknown"), _MAX_REVIEW_ITERATIONS, {}, activated=False)
    return None, {"error": "Max iterations exhausted", "rule_id": rule.get("id")}


def review_pending_rules() -> dict:
    """Review all unreviewed auto-generated rules.

    Returns summary dict with counts of approved, rejected, and errored rules.
    """
    api_key = _get_api_key()
    if not api_key:
        log.error("No ANTHROPIC_API_KEY configured. Cannot review rules.")
        return {"error": "No API key", "approved": 0, "rejected": 0, "errors": 0}

    approved = 0
    rejected = 0
    errors = 0

    for filepath in _AUTO_RULES_DIR.glob("*.yaml"):
        with open(filepath) as f:
            content = f.read()
        # Strip header comment
        clean = content.replace("# AUTO-GENERATED \u2014 do not manually edit\n", "")
        data = yaml.safe_load(clean)
        if not data or "rules" not in data:
            continue

        modified = False
        reviewed_rules = []

        for rule in data["rules"]:
            if rule.get("llm_reviewed", False):
                reviewed_rules.append(rule)
                continue

            activated_rule, review = review_rule(rule, api_key)

            if "error" in review:
                errors += 1
                reviewed_rules.append(rule)  # Keep original on error
            elif activated_rule is not None:
                approved += 1
                reviewed_rules.append(activated_rule)
                modified = True
            else:
                rejected += 1
                # Keep rejected rule but mark it
                rule["llm_reviewed"] = True
                rule["llm_verdict"] = review.get("verdict", "rejected")
                rule["llm_action"] = review.get("recommended_action", "reject")
                reviewed_rules.append(rule)
                modified = True

        if modified:
            data["rules"] = reviewed_rules
            with open(filepath, "w") as f:
                f.write("# AUTO-GENERATED \u2014 do not manually edit\n")
                yaml.dump(data, f, default_flow_style=False, sort_keys=False)

    summary = {"approved": approved, "rejected": rejected, "errors": errors}
    log.info("Review complete: %s", summary)
    return summary
