
"""Tests for real scanner report ingestion."""

import json

import pytest

from security.report_parser import evaluate_reports


def write_report(folder, name, data):
    path = folder / name
    path.write_text(json.dumps(data), encoding="utf-8")



def create_reports(folder, *, bandit=None, vulnerabilities=None, secrets=None):
    """Create isolated sample scanner reports."""
    write_report(
        folder,
        "bandit.json",
        {
            "results": [] if bandit is None else bandit,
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

    write_report(
        folder,
        "trivy-vulnerabilities.json",
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Class": "lang-pkgs",
                    "Type": "pip",
                    "Vulnerabilities": (
                        [] if vulnerabilities is None else vulnerabilities
                    ),
                }
            ]
        },
    )

    write_report(
        folder,
        "trivy-secrets.json",
        {
            "Results": [
                {
                    "Target": "app/example.py",
                    "Secrets": [] if secrets is None else secrets,
                }
            ]
        },
    )



def test_clean_reports_allow_release(tmp_path):
    create_reports(tmp_path)
    assert evaluate_reports(tmp_path)["decision"] == "ALLOW"


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_serious_vulnerability_blocks_release(tmp_path, severity):
    create_reports(
        tmp_path,
        vulnerabilities=[{"Severity": severity}],
    )
    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_detected_secret_blocks_release(tmp_path):
    create_reports(
        tmp_path,
        secrets=[{"RuleID": "test-secret"}],
    )
    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_bandit_finding_blocks_release(tmp_path):
    create_reports(
        tmp_path,
        bandit=[{"test_id": "B602"}],
    )
    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_missing_report_blocks_release(tmp_path):
    create_reports(tmp_path)
    (tmp_path / "trivy-secrets.json").unlink()

    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_invalid_json_blocks_release(tmp_path):
    create_reports(tmp_path)

    (tmp_path / "bandit.json").write_text(
        "{invalid json",
        encoding="utf-8",
    )

    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_empty_trivy_results_blocks_release(tmp_path):
    create_reports(tmp_path)
    write_report(tmp_path, "trivy-vulnerabilities.json", {"Results": []})

    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_missing_bandit_source_coverage_blocks(tmp_path):
    create_reports(tmp_path)

    bandit_path = tmp_path / "bandit.json"
    data = json.loads(bandit_path.read_text(encoding="utf-8"))

    data["metrics"].pop("security/report_parser.py")
    write_report(tmp_path, "bandit.json", data)

    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"


def test_wrong_dependency_target_blocks(tmp_path):
    create_reports(tmp_path)

    vulnerability_path = tmp_path / "trivy-vulnerabilities.json"
    data = json.loads(
        vulnerability_path.read_text(encoding="utf-8")
    )

    data["Results"][0]["Target"] = "unrelated.txt"
    write_report(tmp_path, "trivy-vulnerabilities.json", data)

    assert evaluate_reports(tmp_path)["decision"] == "BLOCK"
