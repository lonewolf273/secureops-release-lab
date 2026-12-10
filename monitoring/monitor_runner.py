
"""Run repeated application health checks and record alerts."""

import argparse
import json
import time
from pathlib import Path
from incident.incident_manager import (
    create_incident,
    update_incident_status,
)
from monitoring.alert_engine import AlertEngine
from monitoring.health_monitor import check_health
from incident.incident_store import (
    find_active_incident,
    load_incident,
    save_incident,
)

def save_monitoring_event(event, path="reports/monitoring-history.jsonl"):
    """Append one monitoring event without overwriting history."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")



def run_monitor(checks=3, interval=2):
    """Run repeated health checks and manage incidents."""
    if checks < 1 or interval < 0:
        raise ValueError(
            "Checks must be positive and interval nonnegative"
        )

    engine = AlertEngine()
    active_incident_id = None

    for number in range(1, checks + 1):
        health = check_health()
        alert = engine.evaluate(health)

        if (
            alert["alert_level"] == "CRITICAL"
            and active_incident_id is None
        ):
            existing_incident = find_active_incident()

            if existing_incident is not None:
                active_incident_id = existing_incident["incident_id"]
                print(
                    f"Existing incident reused: {active_incident_id}"
                )
            else:
                incident = create_incident(alert)
                save_incident(incident)
                active_incident_id = incident["incident_id"]

                print(
                    f"Incident created: {active_incident_id}"
                )

        elif alert["alert_level"] == "RECOVERED":
            if active_incident_id is None:
                existing = find_active_incident()

                if existing is not None:
                    active_incident_id = existing["incident_id"]

            if active_incident_id is not None:
                incident = load_incident(active_incident_id)

                if incident["status"] == "OPEN":
                    incident = update_incident_status(
                        incident, "INVESTIGATING"
                    )
                    save_incident(incident)

                print(
                    f"Incident {active_incident_id}: "
                    "application recovered; "
                    "investigation required."
                )
                active_incident_id = None

        # Record every health check, regardless of incident status.
        event = {
            "check_number": number,
            **alert,
        }

        save_monitoring_event(event)
        print(json.dumps(event, indent=2))

        if number < checks:
            time.sleep(interval)

def main():
    parser = argparse.ArgumentParser(
        description="SecureOps application health monitoring"
    )
    parser.add_argument("--checks", type=int, default=3)
    parser.add_argument("--interval", type=float, default=2)

    args = parser.parse_args()
    run_monitor(checks=args.checks, interval=args.interval)


if __name__ == "__main__":
    main()
