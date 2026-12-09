
"""Tests for repeated SecureOps monitoring."""

import json
from unittest.mock import patch

import pytest

from monitoring.monitor_runner import (
    run_monitor,
    save_monitoring_event,
)


def make_result(status="UP", response_time_ms=100):
    return {
        "timestamp": "2026-12-09T12:00:00+00:00",
        "status": status,
        "response_time_ms": response_time_ms,
    }


def test_three_failures_trigger_critical(tmp_path):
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
    with pytest.raises(ValueError):
        run_monitor(checks=checks, interval=interval)


def test_monitor_recovers_after_outage(tmp_path):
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
            "monitoring.monitor_runner.save_monitoring_event",
            side_effect=lambda event: save_monitoring_event(
                event, history
            ),
        ),
        patch("monitoring.monitor_runner.time.sleep"),
    ):
        run_monitor(checks=5, interval=0)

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
