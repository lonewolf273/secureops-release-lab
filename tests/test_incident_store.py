
"""Automated tests for SecureOps incident storage."""

import json

import pytest

from incident.incident_manager import (
    create_incident,
    update_incident_status,
)
from incident.incident_store import (
    find_active_incident,
    load_incident,
    save_incident,
    validate_incident_id,
)


def make_incident():
    """Create a valid incident for testing."""
    return create_incident({
        "alert_level": "CRITICAL",
        "application_status": "DOWN",
        "consecutive_failures": 3,
    })


def test_save_and_load_incident(tmp_path):
    incident = make_incident()

    path = save_incident(incident, tmp_path)
    loaded = load_incident(incident["incident_id"], tmp_path)

    assert path.exists()
    assert loaded == incident


def test_update_saved_incident(tmp_path):
    incident = make_incident()
    save_incident(incident, tmp_path)

    investigating = update_incident_status(
        incident, "INVESTIGATING"
    )

    save_incident(investigating, tmp_path)

    loaded = load_incident(incident["incident_id"], tmp_path)

    assert loaded["status"] == "INVESTIGATING"
    assert loaded["updated_at"] == investigating["updated_at"]


def test_load_missing_incident(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_incident("INC-AABBCCDD", tmp_path)


@pytest.mark.parametrize(
    "invalid_id",
    [
        "../secrets",
        "INC-123",
        "INC-XXXXXXXX",
        "INC-12345678.json",
        "",
        None,
    ],
)
def test_reject_invalid_incident_ids(invalid_id):
    with pytest.raises(ValueError):
        validate_incident_id(invalid_id)


def test_saved_incident_is_valid_json(tmp_path):
    incident = make_incident()

    path = save_incident(incident, tmp_path)

    data = json.loads(path.read_text(encoding="utf-8"))

    assert data["incident_id"] == incident["incident_id"]
    assert data["severity"] == "CRITICAL"
    assert data["status"] == "OPEN"


def test_find_active_incident_empty_store(tmp_path):
    """Return None when no incidents exist."""
    result = find_active_incident(tmp_path)

    assert result is None


def test_find_active_open_incident(tmp_path):
    """Find a previously saved OPEN incident."""
    incident = make_incident()
    save_incident(incident, tmp_path)

    result = find_active_incident(tmp_path)

    assert result is not None
    assert result["incident_id"] == incident["incident_id"]
    assert result["status"] == "OPEN"


def test_resolved_incident_is_not_active(tmp_path):
    """Ignore incidents that have been resolved."""
    incident = make_incident()

    investigating = update_incident_status(
        incident, "INVESTIGATING"
    )
    resolved = update_incident_status(
        investigating, "RESOLVED"
    )

    save_incident(resolved, tmp_path)

    result = find_active_incident(tmp_path)

    assert result is None


def test_find_active_investigating_incident(tmp_path):
    """Find an incident currently under investigation."""
    incident = make_incident()

    investigating = update_incident_status(
        incident, "INVESTIGATING"
    )
    save_incident(investigating, tmp_path)

    result = find_active_incident(tmp_path)

    assert result is not None
    assert result["status"] == "INVESTIGATING"
