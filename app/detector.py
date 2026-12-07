from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from app.config import settings
from app.models import LogEvent


class AnomalyDetector:
    """Sliding-window behavioral detector for brute-force and high-frequency anomalies."""

    def __init__(self):
        self.failed_attempts: dict[str, deque[datetime]] = defaultdict(deque)

    def evaluate(self, event: LogEvent) -> tuple[bool, str]:
        ip_str = str(event.source_ip)
        now = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
        cutoff = now - timedelta(seconds=settings.time_window_seconds)

        # Clean expired timestamps outside the sliding window
        window = self.failed_attempts[ip_str]
        while window and window[0] < cutoff:
            window.popleft()

        # Immediate trigger for high-severity signatures
        if event.event_type in {"SQLI_ATTEMPT", "PORT_SCAN", "RCE_PAYLOAD"}:
            return True, f"High-severity signature detected: {event.event_type}"

        # Track authentication / unauthorized failures
        if event.event_type in {"AUTH_FAILED", "WEB_401", "WEB_403"}:
            window.append(now)
            if len(window) >= settings.failed_login_threshold:
                return (
                    True,
                    f"Brute-force threshold exceeded ({len(window)} failures in {settings.time_window_seconds}s)",
                )

        return False, "Normal activity"