from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress

from parser import AuthEvent

@dataclass
class Alert:
    source_ip: str
    failure_count: int
    first_seen: datetime
    last_seen: datetime
    usernames: tuple[str, ...]
    trusted: bool = False

def is_trusted(source_ip: str, allowlist: list[str]) -> bool:
    # Check whether an IP matches any trusted IP or network range.
    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        # A bad IP from a log line is never trusted.
        return False

    for entry in allowlist:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            # Skip a bad allowlist entry instead of crashing.
            continue

        if address in network:
            return True

    return False

def detect_brute_force(events: list[AuthEvent], threshold: int = 5, window: timedelta = timedelta(minutes=10), allowlist: list[str] | None = None,) -> list[Alert]:
    
    if allowlist is None:
        allowlist = []
    
    failed_logins = defaultdict(list)

    for event in events:
        if event.result == "failed":
            failed_logins[event.source_ip].append(event)

    alerts = []

    for source_ip, failures in failed_logins.items():
        # Put this IP's failures in time order.
        failures.sort(key=lambda event: event.timestamp)

        # Remember the biggest burst we find for this IP.
        biggest_burst = []

        # Try each failure as the start of a 10-minute window.
        for start_event in failures:
            window_start = start_event.timestamp
            window_end = window_start + window

            # Collect the failures inside this window.
            current_burst = []
            for event in failures:
                if window_start <= event.timestamp <= window_end:
                    current_burst.append(event)

            # Keep this burst if it is the biggest so far.
            if len(current_burst) > len(biggest_burst):
                biggest_burst = current_burst

        # Alert only if the biggest burst reaches the threshold.
        if len(biggest_burst) >= threshold:
            first_seen = biggest_burst[0].timestamp
            last_seen = biggest_burst[-1].timestamp
            usernames = tuple(sorted(set(event.username for event in biggest_burst)))

            alert = Alert(
                source_ip=source_ip,
                failure_count=len(biggest_burst),
                first_seen=first_seen,
                last_seen=last_seen,
                usernames=usernames,
                trusted=is_trusted(source_ip, allowlist),
            )
            alerts.append(alert)

    return alerts