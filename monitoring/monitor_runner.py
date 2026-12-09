
"""Run repeated application health checks and record alerts."""

import argparse
import json
import time
from pathlib import Path

from monitoring.alert_engine import AlertEngine
from monitoring.health_monitor import check_health


def save_monitoring_event(event, path="reports/monitoring-history.jsonl"):
    """Append one monitoring event without overwriting history."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


def run_monitor(checks=3, interval=2):
    """Run a fixed number of health checks."""
    if checks < 1 or interval < 0:
        raise ValueError("Checks must be positive and interval nonnegative")

    engine = AlertEngine()

    for number in range(1, checks + 1):
        health = check_health()
        alert = engine.evaluate(health)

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
