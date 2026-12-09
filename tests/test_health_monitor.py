
"""Automated tests for SecureOps application health monitoring."""

import json
from io import BytesIO
from unittest.mock import patch
from urllib.error import URLError

from monitoring.health_monitor import check_health, save_health_result


class MockResponse:
    """Simulate an HTTP response from the application."""

    def __init__(self, status=200, body=None):
        self.status = status
        self.body = body or {"status": "healthy"}

    def read(self):
        return json.dumps(self.body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def test_healthy_application():
    with patch(
        "monitoring.health_monitor.open_health_url",
        return_value=MockResponse(),
    ):
        result = check_health()

    assert result["status"] == "UP"
    assert result["http_status"] == 200
    assert result["response_time_ms"] >= 0


def test_unhealthy_application_response():
    with patch(
        "monitoring.health_monitor.open_health_url",
        return_value=MockResponse(
            status=200,
            body={"status": "unhealthy"},
        ),
    ):
        result = check_health()

    assert result["status"] == "DOWN"
    assert result["http_status"] == 200


def test_connection_failure():
    with patch(
        "monitoring.health_monitor.open_health_url",
        side_effect=URLError("Connection refused"),
    ):
        result = check_health()

    assert result["status"] == "DOWN"
    assert result["http_status"] is None
    assert "Connection refused" in result["error"]


def test_health_result_saved(tmp_path):
    result = {
        "status": "DOWN",
        "response_time_ms": 100.0,
    }

    output = tmp_path / "health-status.json"

    save_health_result(result, output)

    saved = json.loads(output.read_text(encoding="utf-8"))

    assert saved == result

def test_disallowed_url_is_rejected():
    with patch("monitoring.health_monitor.open_health_url") as mocked_open:
        result = check_health("file:///C:/Windows/win.ini")

    assert result["status"] == "DOWN"
    assert "not permitted" in result["error"]
    mocked_open.assert_not_called()


def test_redirect_handler_blocks_redirects():
    """Ensure the HTTP client refuses redirected requests."""
    from monitoring.health_monitor import NoRedirectHandler

    handler = NoRedirectHandler()

    redirected_request = handler.redirect_request(
        req=None,
        fp=None,
        code=302,
        msg="Found",
        headers={"Location": "http://example.com"},
        newurl="http://example.com",
    )

    assert redirected_request is None
