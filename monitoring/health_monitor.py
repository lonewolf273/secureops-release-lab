
"""Lightweight application health monitoring for SecureOps."""

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener


DEFAULT_URL = "http://127.0.0.1:8000/health"


class NoRedirectHandler(HTTPRedirectHandler):
    """Prevent the health monitor from following redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_health_url(url, timeout):
    """Open the health endpoint without following redirects."""
    opener = build_opener(NoRedirectHandler())
    return opener.open(url, timeout=timeout)

def check_health(url=DEFAULT_URL, timeout=5):
    """Check application availability and response time."""
    start = time.perf_counter()

    try:
        parsed = urlsplit(url)

        # Only allow HTTP(S) requests to the local application.
        if (
            parsed.scheme not in ("http", "https")
            or parsed.hostname not in ("127.0.0.1", "localhost", "::1")
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("Monitoring URL is not permitted")

        # B310: URL scheme and local hostname checked above.
        with open_health_url(url, timeout=timeout) as response:
            status_code = response.status
            response_data = json.loads(response.read())

        response_time_ms = round(
            (time.perf_counter() - start) * 1000, 2
        )

        healthy = (
            status_code == 200
            and response_data.get("status") == "healthy"
        )

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "url": url,
            "status": "UP" if healthy else "DOWN",
            "http_status": status_code,
            "response_time_ms": response_time_ms,
        }

    except (HTTPError, URLError, TimeoutError, ValueError) as error:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "url": url,
            "status": "DOWN",
            "http_status": None,
            "response_time_ms": round(
                (time.perf_counter() - start) * 1000, 2
            ),
            "error": str(error),
        }


def save_health_result(result, output_path="reports/health-status.json"):
    """Save the latest monitoring result."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8",
    )


def main():
    result = check_health()
    save_health_result(result)

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
