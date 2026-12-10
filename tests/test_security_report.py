
"""Tests for consolidated security reporting."""

import json

import pytest

from security.security_report import (
    create_markdown_report,
    generate_security_report,
    save_security_report,
)


def write_json(folder, filename, data):
    """Write an isolated test report."""
    (folder / filename).write_text(
        json.dumps(data),
        encoding="utf-8",
    )


def create_test_evidence(folder, decision="ALLOW"):
    """Create synthetic, non-sensitive security evidence."""

    write_json(
        folder,
        "bandit.json",
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": {},
                "app/main.py": {},
                "security/release_gate.py": {},
                "security/report_parser.py": {},
                "security/security_report.py": {},
                "monitoring/health_monitor.py": {},
                "monitoring/alert_engine.py": {},
                "monitoring/monitor_runner.py": {},
                "incident/incident_manager.py": {},
                "incident/incident_store.py": {},
            },
        },
    )

    write_json(
        folder,
        "trivy-vulnerabilities.json",
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Class": "lang-pkgs",
                    "Type": "pip",
                    "Vulnerabilities": [],
                }
            ],
        },
    )

    write_json(
        folder,
        "trivy-secrets.json",
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Secrets": [],
                }
            ],
        },
    )

    write_json(
        folder,
        "release-decision.json",
        {
            "decision": decision,
            "reason": (
                "All required security checks passed"
                if decision == "ALLOW"
                else "Security policy blocked release"
            ),
        },
    )


def test_clean_security_summary(tmp_path):
    create_test_evidence(tmp_path)

    summary = generate_security_report(tmp_path)

    assert summary["release_decision"] == "ALLOW"
    assert summary["bandit_findings"] == 0
    assert summary["high_vulnerabilities"] == 0
    assert summary["critical_vulnerabilities"] == 0
    assert summary["secret_findings"] == 0


def test_blocked_release_is_reported(tmp_path):
    create_test_evidence(tmp_path, decision="BLOCK")

    summary = generate_security_report(tmp_path)

    assert summary["release_decision"] == "BLOCK"
    assert "blocked" in summary["release_reason"].lower()


def test_missing_report_is_rejected(tmp_path):
    create_test_evidence(tmp_path)

    (tmp_path / "trivy-secrets.json").unlink()

    with pytest.raises(FileNotFoundError):
        generate_security_report(tmp_path)


def test_security_report_files_created(tmp_path):
    create_test_evidence(tmp_path)

    summary = generate_security_report(tmp_path)
    json_path, markdown_path = save_security_report(
        summary, tmp_path
    )

    assert json_path.exists()
    assert markdown_path.exists()

    saved = json.loads(
        json_path.read_text(encoding="utf-8")
    )

    assert saved["release_decision"] == "ALLOW"
    assert "Security Findings" in markdown_path.read_text(
        encoding="utf-8"
    )


def test_markdown_contains_block_decision(tmp_path):
    create_test_evidence(tmp_path, decision="BLOCK")

    summary = generate_security_report(tmp_path)
    markdown = create_markdown_report(summary)

    assert "**Decision: BLOCK**" in markdown
    assert "Security Recommendations" in markdown
