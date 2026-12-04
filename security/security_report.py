
"""Generate a consolidated security report from scanner evidence."""

import json
from datetime import datetime, timezone
from pathlib import Path

from security.report_parser import (
    load_report,
    parse_bandit,
    parse_trivy_vulnerabilities,
    parse_trivy_secrets,
)


def generate_security_report(report_dir="reports"):
    """Create a summary using validated security reports."""
    folder = Path(report_dir)

    bandit = load_report(folder / "bandit.json")
    vulnerabilities = load_report(
        folder / "trivy-vulnerabilities.json"
    )
    secrets = load_report(folder / "trivy-secrets.json")
    decision = load_report(folder / "release-decision.json")

    # Reuse the existing scanner report validators.
    bandit_result = parse_bandit(bandit)
    vulnerability_result = parse_trivy_vulnerabilities(
        vulnerabilities
    )
    secret_result = parse_trivy_secrets(secrets)

    if decision.get("decision") not in ("ALLOW", "BLOCK"):
        raise ValueError("Invalid release decision")

    if not isinstance(decision.get("reason"), str):
        raise ValueError("Missing release decision reason")

    bandit_findings = bandit["results"]

    vulnerability_findings = [
        finding
        for result in vulnerabilities["Results"]
        for finding in result.get("Vulnerabilities", [])
    ]

    secret_findings = [
        finding
        for result in secrets["Results"]
        for finding in result.get("Secrets", [])
    ]

    # Never include secret values in the consolidated report.
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit_sha": decision.get("commit_sha", "unknown"),
        "scanner_outcomes": decision.get("scanner_outcomes", {}),
        "release_decision": decision["decision"],
        "release_reason": decision["reason"],
        "bandit_findings": len(bandit_findings),
        "high_vulnerabilities": vulnerability_result["high"],
        "critical_vulnerabilities": vulnerability_result["critical"],
        "secret_findings": len(secret_findings),
        "scanner_status": {
            "bandit": bandit_result["status"],
            "dependency": vulnerability_result["status"],
            "secrets": secret_result["status"],
        },
    }

    return summary


def create_markdown_report(summary):
    """Convert the security summary into Markdown."""
    return f"""# SecureOps Release Lab - Security Report

## Report Information

- Generated: {summary['generated_at']}
- Commit: {summary['commit_sha']}
- Release Decision: **{summary['release_decision']}**
- Reason: {summary['release_reason']}

## Security Findings

| Security Check | Findings |
|---|---:|
| Bandit Code Security | {summary['bandit_findings']} |
| High Dependency Vulnerabilities | {summary['high_vulnerabilities']} |
| Critical Dependency Vulnerabilities | {summary['critical_vulnerabilities']} |
| Detected Secrets | {summary['secret_findings']} |

## Scanner Status

| Scanner | Status |
|---|---|
| Bandit | {summary['scanner_status']['bandit']} |
| Trivy Dependencies | {summary['scanner_status']['dependency']} |
| Trivy Secrets | {summary['scanner_status']['secrets']} |

## Release Assessment

**Decision: {summary['release_decision']}**

{summary['release_reason']}

## Security Recommendations

- Investigate reported vulnerabilities and code findings.
- Remove exposed credentials and rotate affected secrets.
- Re-run security scans after remediation.
- Review security evidence before approving a release.

---
Generated automatically by SecureOps Release Lab.
"""


def save_security_report(summary, report_dir="reports"):
    """Save consolidated reports as JSON and Markdown."""
    folder = Path(report_dir)
    folder.mkdir(parents=True, exist_ok=True)

    json_path = folder / "security-summary.json"
    markdown_path = folder / "security-summary.md"

    json_path.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )

    markdown_path.write_text(
        create_markdown_report(summary),
        encoding="utf-8",
    )

    return json_path, markdown_path


def main():
    """Generate security reports from existing scan evidence."""
    summary = generate_security_report()
    json_path, markdown_path = save_security_report(summary)

    print("Security report generated successfully.")
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {markdown_path}")
    print(f"Release decision: {summary['release_decision']}")


if __name__ == "__main__":
    main()
