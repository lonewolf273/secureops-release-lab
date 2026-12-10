
"""Persistent JSON incident storage for SecureOps."""

import json
import re
from pathlib import Path


DEFAULT_STORE = "reports/incidents"


def validate_incident_id(incident_id):
    """Validate incident identifiers before file access."""
    if not isinstance(incident_id, str) or not re.fullmatch(
        r"INC-[A-F0-9]{8}", incident_id
    ):
        raise ValueError("Invalid incident ID")


def save_incident(incident, store_dir=DEFAULT_STORE):
    """Save a new or updated incident as JSON."""
    incident_id = incident["incident_id"]
    validate_incident_id(incident_id)

    folder = Path(store_dir)
    folder.mkdir(parents=True, exist_ok=True)

    path = folder / f"{incident_id}.json"

    path.write_text(
        json.dumps(incident, indent=2),
        encoding="utf-8",
    )

    return path


def load_incident(incident_id, store_dir=DEFAULT_STORE):
    """Retrieve a saved incident using its ID."""
    validate_incident_id(incident_id)

    path = Path(store_dir) / f"{incident_id}.json"

    if not path.is_file():
        raise FileNotFoundError(
            f"Incident {incident_id} does not exist"
        )

    return json.loads(path.read_text(encoding="utf-8"))


def find_active_incident(store_dir=DEFAULT_STORE):
    """Find the most recently updated unresolved incident."""
    folder = Path(store_dir)

    if not folder.exists():
        return None

    active_incidents = []

    for path in folder.glob("INC-*.json"):
        try:
            incident = json.loads(path.read_text(encoding="utf-8"))

            if (
                incident.get("status") in ("OPEN", "INVESTIGATING")
                and incident.get("source") == "SecureOps Health Monitor"
                and incident.get("incident_id") == path.stem
            ):
                validate_incident_id(incident["incident_id"])
                active_incidents.append(incident)

        except (OSError, ValueError, TypeError):
            continue

    if not active_incidents:
        return None

    return max(
        active_incidents,
        key=lambda item: item.get("updated_at", ""),
    )
