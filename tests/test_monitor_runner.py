
"""Tests for repeated SecureOps monitoring and incident integration."""

import json
from unittest.mock import patch

import pytest

from monitoring.monitor_runner import (
    run_monitor,
    save_monitoring_event,
)


def make_result(status="UP", response_time_ms=100):
    """Create a simulated application health-check result."""
    return {
        "timestamp": "2026-12-09T12:00:00+00:00",
        "status": status,
        "response_time_ms": response_time_ms,
    }


def test_three_failures_trigger_critical(tmp_path):
    """Three consecutive failures trigger a CRITICAL alert."""
    history = tmp_path / "monitoring-history.jsonl"

    results = [
        make_result("DOWN", 100),
        make_result("DOWN", 110),
        make_result("DOWN", 120),
    ]

    with (
        patch(
            "monitoring.monitor_runner.check_health",
            side_effect=results,
        ),
        patch(
            "monitoring.monitor_runner.find_active_incident",
            return_value=None,
        ),
        patch(
            "monitoring.monitor_runner.save_incident",
        ),
        patch(
            "monitoring.monitor_runner.save_monitoring_event",
            side_effect=lambda event: save_monitoring_event(
                event, history
            ),
        ),
        patch("monitoring.monitor_runner.time.sleep"),
    ):
        run_monitor(checks=3, interval=0)

    events = [
        json.loads(line)
        for line in history.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 3
    assert [
        event["alert_level"] for event in events
    ] == ["WARNING", "WARNING", "CRITICAL"]


def test_monitoring_history_appends(tmp_path):
    """Monitoring history should append rather than overwrite records."""
    history = tmp_path / "history.jsonl"

    save_monitoring_event(
        {"alert_level": "WARNING"}, history
    )
    save_monitoring_event(
        {"alert_level": "CRITICAL"}, history
    )

    events = [
        json.loads(line)
        for line in history.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 2
    assert events[0]["alert_level"] == "WARNING"
    assert events[1]["alert_level"] == "CRITICAL"


@pytest.mark.parametrize(
    "checks,interval",
    [(0, 2), (-1, 2), (3, -1)],
)
def test_invalid_monitoring_arguments(checks, interval):
    """Reject invalid monitoring arguments."""
    with pytest.raises(ValueError):
        run_monitor(checks=checks, interval=interval)


def test_monitor_recovers_after_outage(tmp_path):
    """Application recovery updates the incident to INVESTIGATING."""
    history = tmp_path / "recovery-history.jsonl"

    results = [
        make_result("DOWN", 100),
        make_result("DOWN", 110),
        make_result("DOWN", 120),
        make_result("UP", 90),
        make_result("UP", 80),
    ]

    with (
        patch(
            "monitoring.monitor_runner.check_health",
            side_effect=results,
        ),
        patch(
            "monitoring.monitor_runner.find_active_incident",
            return_value=None,
        ),
        patch(
            "monitoring.monitor_runner.save_incident",
        ) as mocked_save,
        patch(
            "monitoring.monitor_runner.load_incident",
        ) as mocked_load,
        patch(
            "monitoring.monitor_runner.save_monitoring_event",
            side_effect=lambda event: save_monitoring_event(
                event, history
            ),
        ),
        patch("monitoring.monitor_runner.time.sleep"),
    ):
        # Simulated storage. No real incident files are modified.
        saved = []

        def fake_save(incident):
            saved.append(incident.copy())

        def fake_load(incident_id):
            for incident in reversed(saved):
                if incident["incident_id"] == incident_id:
                    return incident.copy()
            raise FileNotFoundError(incident_id)

        mocked_save.side_effect = fake_save
        mocked_load.side_effect = fake_load

        run_monitor(checks=5, interval=0)

    # Validate monitoring history.
    events = [
        json.loads(line)
        for line in history.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert [event["alert_level"] for event in events] == [
        "WARNING",
        "WARNING",
        "CRITICAL",
        "RECOVERED",
        "HEALTHY",
    ]

    assert events[3]["consecutive_failures"] == 0
    assert events[4]["consecutive_failures"] == 0

    # Validate incident state before and after recovery.
    assert len(saved) == 2

    original_incident = saved[0]
    updated_incident = saved[1]

    assert original_incident["status"] == "OPEN"
    assert updated_incident["status"] == "INVESTIGATING"

    assert (
        original_incident["incident_id"]
        == updated_incident["incident_id"]
    )

    assert updated_incident["resolved_at"] is None


def test_critical_alert_creates_one_incident():
    """Repeated CRITICAL alerts create only one incident per run."""
    results = [
        make_result("DOWN", 100),
        make_result("DOWN", 110),
        make_result("DOWN", 120),
        make_result("DOWN", 130),
    ]

    created_incidents = []

    def fake_save_incident(incident):
        created_incidents.append(incident.copy())

    with (
        patch(
            "monitoring.monitor_runner.check_health",
            side_effect=results,
        ),
        patch(
            "monitoring.monitor_runner.find_active_incident",
            return_value=None,
        ),
        patch(
            "monitoring.monitor_runner.save_incident",
            side_effect=fake_save_incident,
        ),
        patch(
            "monitoring.monitor_runner.save_monitoring_event",
        ),
        patch("monitoring.monitor_runner.time.sleep"),
    ):
        run_monitor(checks=4, interval=0)

    assert len(created_incidents) == 1

    incident = created_incidents[0]

    assert incident["severity"] == "CRITICAL"
    assert incident["status"] == "OPEN"
    assert incident["incident_id"].startswith("INC-")


def test_existing_incident_is_reused():
    """Reuse an existing OPEN incident instead of creating a duplicate."""
    existing_incident = {
        "incident_id": "INC-AABBCCDD",
        "status": "OPEN",
        "severity": "CRITICAL",
    }

    results = [
        make_result("DOWN", 100),
        make_result("DOWN", 110),
        make_result("DOWN", 120),
        make_result("DOWN", 130),
    ]

    with (
        patch(
            "monitoring.monitor_runner.check_health",
            side_effect=results,
        ),
        patch(
            "monitoring.monitor_runner.find_active_incident",
            return_value=existing_incident,
        ) as mocked_lookup,
        patch(
            "monitoring.monitor_runner.create_incident",
        ) as mocked_create,
        patch(
            "monitoring.monitor_runner.save_incident",
        ) as mocked_save,
        patch(
            "monitoring.monitor_runner.save_monitoring_event",
        ),
        patch("monitoring.monitor_runner.time.sleep"),
    ):
        run_monitor(checks=4, interval=0)

    mocked_lookup.assert_called_once()
    mocked_create.assert_not_called()
    mocked_save.assert_not_called()
