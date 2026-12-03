
import json

from security.release_gate import evaluate_release, save_decision


def test_safe_release_allowed():
    results = {
        "bandit": {"status": "passed"},
        "dependency": {"status": "passed", "high": 0, "critical": 0},
        "secrets": {"status": "passed"},
    }

    assert evaluate_release(results)["decision"] == "ALLOW"


def test_high_vulnerability_blocks_release():
    results = {
        "bandit": {"status": "passed"},
        "dependency": {"status": "passed", "high": 1, "critical": 0},
        "secrets": {"status": "passed"},
    }

    assert evaluate_release(results)["decision"] == "BLOCK"


def test_failed_secret_scan_blocks_release():
    results = {
        "bandit": {"status": "passed"},
        "dependency": {"status": "passed", "high": 0, "critical": 0},
        "secrets": {"status": "failed"},
    }

    assert evaluate_release(results)["decision"] == "BLOCK"


def test_missing_scan_blocks_release():
    results = {
        "bandit": {"status": "passed"},
        "dependency": {"status": "passed", "high": 0, "critical": 0},
    }

    assert evaluate_release(results)["decision"] == "BLOCK"


def test_decision_report_saved(tmp_path):
    decision = {"decision": "BLOCK", "reason": "Security policy violation"}
    output = tmp_path / "release-decision.json"

    save_decision(decision, output)

    saved = json.loads(output.read_text(encoding="utf-8"))
    assert saved == decision
