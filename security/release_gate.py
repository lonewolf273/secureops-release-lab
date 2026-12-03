
"""Security-based release approval engine."""

import json
from pathlib import Path


REQUIRED_SCANS = {"bandit", "dependency", "secrets"}



def evaluate_release(scan_results):
    """Fail closed when security evidence is missing or invalid."""

    if not isinstance(scan_results, dict):
        return {
            "decision": "BLOCK",
            "reason": "Invalid scan results",
        }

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
            for severity in ("high", "critical"):
                count = result.get(severity)

                if type(count) is not int or count < 0:
                    return {
                        "decision": "BLOCK",
                        "reason": f"Invalid or missing {severity} count",
                    }

            if result["high"] > 0 or result["critical"] > 0:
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
