
"""Health monitoring alert evaluation for SecureOps."""


class AlertEngine:
    """Track failures and evaluate monitoring results."""

    def __init__(self, slow_threshold_ms=500, critical_failures=3):
        self.slow_threshold_ms = slow_threshold_ms
        self.critical_failures = critical_failures
        self.consecutive_failures = 0
        self.previous_status = None

    def evaluate(self, health_result):
        """Classify one application health check."""

        status = health_result["status"]
        response_time = health_result["response_time_ms"]

        if status == "DOWN":
            self.consecutive_failures += 1

            if self.consecutive_failures >= self.critical_failures:
                alert = "CRITICAL"
            else:
                alert = "WARNING"

        elif status == "UP":
            was_down = self.previous_status == "DOWN"
            self.consecutive_failures = 0

            if was_down:
                alert = "RECOVERED"
            elif response_time > self.slow_threshold_ms:
                alert = "SLOW"
            else:
                alert = "HEALTHY"

        else:
            raise ValueError("Invalid application health status")

        self.previous_status = status

        return {
            "timestamp": health_result["timestamp"],
            "application_status": status,
            "alert_level": alert,
            "consecutive_failures": self.consecutive_failures,
            "response_time_ms": response_time,
        }
