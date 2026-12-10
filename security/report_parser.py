
"""Read real Bandit and Trivy reports for release decisions."""

import json
import sys
from pathlib import Path

from security.release_gate import evaluate_release, save_decision


def load_report(path):
    """Read JSON, rejecting missing or malformed evidence."""
    with Path(path).open(encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Report must be a JSON object")

    return data


def parse_bandit(data):
    """Require source coverage and block scan errors or findings."""
    findings = data.get("results")
    errors = data.get("errors")
    metrics = data.get("metrics")

    if not isinstance(findings, list) or not isinstance(errors, list):
        raise ValueError("Invalid Bandit report structure")

    if not isinstance(metrics, dict):
        raise ValueError("Missing Bandit scan metrics")

    scanned_files = {
        name.replace("\\", "/")
        for name in metrics
        if name != "_totals"
    }

    required_files = {
        "app/main.py",
        "security/release_gate.py",
        "security/report_parser.py",
        "security/security_report.py",
        "monitoring/health_monitor.py",
        "monitoring/alert_engine.py",
        "monitoring/monitor_runner.py",
        "incident/incident_manager.py",
        "incident/incident_store.py",
    }

    if not required_files.issubset(scanned_files):
        raise ValueError("Bandit did not cover required source files")

    return {
        "status": "passed" if not findings and not errors else "failed",
    }


def parse_trivy_vulnerabilities(data):
    """Count dependency vulnerabilities by severity."""
    results = data.get("Results")

    if not isinstance(results, list) or not results:
        raise ValueError("Missing Trivy vulnerability scan results")

    # Verify the expected Python dependency target was scanned
    if not any(
        isinstance(result, dict)
        and result.get("Target") == "requirements.txt"
        and result.get("Type") == "pip"
        and result.get("Class") == "lang-pkgs"
        for result in results
    ):
        raise ValueError(
            "Trivy did not report the expected dependency target"
        )

    high = 0
    critical = 0

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Invalid Trivy result")

        vulnerabilities = result.get("Vulnerabilities", [])

        if not isinstance(vulnerabilities, list):
            raise ValueError("Invalid vulnerability list")

        for finding in vulnerabilities:
            if not isinstance(finding, dict):
                raise ValueError("Invalid vulnerability finding")

            severity = finding.get("Severity")

            if severity not in (
                "UNKNOWN",
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
            ):
                raise ValueError("Invalid vulnerability severity")

            high += severity == "HIGH"
            critical += severity == "CRITICAL"

    return {
        "status": "passed",
        "high": high,
        "critical": critical,
    }


def parse_trivy_secrets(data):
    """Block when Trivy reports detected secrets."""
    results = data.get("Results")

    if not isinstance(results, list) or not results:
        raise ValueError("Missing Trivy secret scan results")

    count = 0

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Invalid Trivy result")

        secrets = result.get("Secrets", [])

        if not isinstance(secrets, list):
            raise ValueError("Invalid secrets list")

        count += len(secrets)

    return {
        "status": "passed" if count == 0 else "failed",
    }


def evaluate_reports(report_dir="reports"):
    """Evaluate reports; block if evidence cannot be read."""
    folder = Path(report_dir)

    try:
        results = {
            "bandit": parse_bandit(
                load_report(folder / "bandit.json")
            ),
            "dependency": parse_trivy_vulnerabilities(
                load_report(folder / "trivy-vulnerabilities.json")
            ),
            "secrets": parse_trivy_secrets(
                load_report(folder / "trivy-secrets.json")
            ),
        }

        return evaluate_release(results)

    except (OSError, ValueError, json.JSONDecodeError) as error:
        return {
            "decision": "BLOCK",
            "reason": f"Invalid or missing security evidence: {error}",
        }


def main():
    """Evaluate security evidence and save the release decision."""
    decision = evaluate_reports()

    save_decision(
        decision,
        "reports/release-decision.json",
    )

    print(json.dumps(decision, indent=2))

    return 0 if decision["decision"] == "ALLOW" else 1


if __name__ == "__main__":
    sys.exit(main())
