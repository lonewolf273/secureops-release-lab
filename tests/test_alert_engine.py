
"""Automated tests for the SecureOps alert engine."""

from monitoring.alert_engine import AlertEngine


def make_health_result(status="UP", response_time_ms=100):
    """Generate a sample health monitoring result."""
    return {
        "timestamp": "2026-12-09T12:00:00+00:00",
        "status": status,
        "response_time_ms": response_time_ms,
    }


def test_healthy_application():
    engine = AlertEngine()

    result = engine.evaluate(make_health_result())

    assert result["alert_level"] == "HEALTHY"
    assert result["consecutive_failures"] == 0


def test_slow_application():
    engine = AlertEngine(slow_threshold_ms=500)

    result = engine.evaluate(
        make_health_result(response_time_ms=650)
    )

    assert result["alert_level"] == "SLOW"


def test_first_failure_warning():
    engine = AlertEngine()

    result = engine.evaluate(make_health_result(status="DOWN"))

    assert result["alert_level"] == "WARNING"
    assert result["consecutive_failures"] == 1


def test_three_failures_trigger_critical():
    engine = AlertEngine(critical_failures=3)

    engine.evaluate(make_health_result(status="DOWN"))
    engine.evaluate(make_health_result(status="DOWN"))
    result = engine.evaluate(make_health_result(status="DOWN"))

    assert result["alert_level"] == "CRITICAL"
    assert result["consecutive_failures"] == 3


def test_recovery_after_failure():
    engine = AlertEngine()

    engine.evaluate(make_health_result(status="DOWN"))
    result = engine.evaluate(make_health_result(status="UP"))

    assert result["alert_level"] == "RECOVERED"
    assert result["consecutive_failures"] == 0


def test_invalid_health_status():
    engine = AlertEngine()

    try:
        engine.evaluate(make_health_result(status="UNKNOWN"))
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid health status was accepted")
