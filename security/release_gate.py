
"""Security-based release approval engine."""

import json
from pathlib import Path


REQUIRED_SCANS = {"bandit", "dependency", "secrets"}


def evaluate_release(scan_results):
    """Evaluate security scan results before release."""

    missing = REQUIRED_SCANS - set(scan_results)

    if missing:
        return {
            "decision": "BLOCK",
            "reason": f"Missing required scans: {', '.join(sorted(missing))}",
        }

    for scanner in sorted(REQUIRED_SCANS):
        result = scan_results[scanner]

        if not isinstance(result, dict):
            return {
                "decision": "BLOCK",
                "reason": f"Invalid result for {scanner}",
            }

        if result.get("status") != "passed":
            return {
                "decision": "BLOCK",
                "reason": f"{scanner} scan did not pass",
            }

        if scanner == "dependency":
            if (
                result.get("high", 0) > 0
                or result.get("critical", 0) > 0
            ):
                return {
                    "decision": "BLOCK",
                    "reason": "High or critical dependency vulnerabilities detected",
                }

    return {
        "decision": "ALLOW",
        "reason": "All required security checks passed",
    }


def save_decision(decision, output_path):
    """Write a release decision report."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(decision, indent=2), encoding="utf-8")
