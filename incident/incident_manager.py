
"""Incident management engine for SecureOps Release Lab."""

from datetime import datetime, timezone
from uuid import uuid4


VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}
VALID_SEVERITIES = {"WARNING", "CRITICAL"}


def create_incident(alert):
    """Create a structured incident from a monitoring alert."""

    severity = alert.get("alert_level")

    if severity not in VALID_SEVERITIES:
        raise ValueError("Only WARNING or CRITICAL alerts create incidents")

    timestamp = datetime.now(timezone.utc).isoformat()

    incident = {
        "incident_id": f"INC-{uuid4().hex[:8].upper()}",
        "title": "Application availability incident",
        "description": (
            f"Application reported {alert['application_status']} "
            f"with {alert['consecutive_failures']} "
            "consecutive failures."
        ),
        "severity": severity,
        "status": "OPEN",
        "source": "SecureOps Health Monitor",
        "created_at": timestamp,
        "updated_at": timestamp,
        "resolved_at": None,
    }

    return incident

def update_incident_status(incident, new_status):
    """Update incident lifecycle status."""

    if new_status not in VALID_STATUSES:
        raise ValueError("Invalid incident status")

    if incident["status"] == "RESOLVED":
        raise ValueError("A resolved incident cannot be modified")

    if (
        incident["status"] == "OPEN"
        and new_status == "RESOLVED"
    ):
        raise ValueError(
            "Incident must be investigated before resolution"
        )

    updated = incident.copy()
    updated["status"] = new_status
    updated["updated_at"] = datetime.now(timezone.utc).isoformat()

    if new_status == "RESOLVED":
        updated["resolved_at"] = updated["updated_at"]

    return updated
