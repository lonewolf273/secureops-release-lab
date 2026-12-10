
"""Automated tests for SecureOps incident management."""

import pytest

from incident.incident_manager import (
    create_incident,
    update_incident_status,
)


def make_alert(level="CRITICAL"):
    """Create a sample monitoring alert."""
    return {
        "alert_level": level,
        "application_status": "DOWN",
        "consecutive_failures": 3,
    }


def test_create_critical_incident():
    incident = create_incident(make_alert())

    assert incident["incident_id"].startswith("INC-")
    assert incident["severity"] == "CRITICAL"
    assert incident["status"] == "OPEN"
    assert incident["resolved_at"] is None
    assert "3 consecutive failures" in incident["description"]


def test_create_warning_incident():
    incident = create_incident(make_alert("WARNING"))

    assert incident["severity"] == "WARNING"
    assert incident["status"] == "OPEN"


def test_reject_non_incident_alert():
    with pytest.raises(ValueError):
        create_incident(make_alert("HEALTHY"))


def test_incident_investigation():
    incident = create_incident(make_alert())

    updated = update_incident_status(
        incident, "INVESTIGATING"
    )

    assert updated["status"] == "INVESTIGATING"
    assert incident["status"] == "OPEN"


def test_incident_resolution():
    incident = create_incident(make_alert())

    investigating = update_incident_status(
        incident, "INVESTIGATING"
    )

    resolved = update_incident_status(
        investigating, "RESOLVED"
    )

    assert resolved["status"] == "RESOLVED"
    assert resolved["resolved_at"] is not None


def test_cannot_resolve_without_investigation():
    incident = create_incident(make_alert())

    with pytest.raises(ValueError):
        update_incident_status(incident, "RESOLVED")


def test_cannot_modify_resolved_incident():
    incident = create_incident(make_alert())

    investigating = update_incident_status(
        incident, "INVESTIGATING"
    )

    resolved = update_incident_status(
        investigating, "RESOLVED"
    )

    with pytest.raises(ValueError):
        update_incident_status(resolved, "OPEN")


def test_invalid_incident_status():
    incident = create_incident(make_alert())

    with pytest.raises(ValueError):
        update_incident_status(incident, "UNKNOWN")


def test_unique_incident_ids():
    first = create_incident(make_alert())
    second = create_incident(make_alert())

    assert first["incident_id"] != second["incident_id"]
