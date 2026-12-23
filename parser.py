import re

from dataclasses import dataclass
from datetime import datetime

@dataclass
class AuthEvent:
    timestamp: datetime
    username: str
    source_ip: str
    result: str = 'failed'
    invalid_user: bool = False

AUTH_PATTERN  = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: (?P<result>Failed|Accepted) password for "
    r"(?P<invalid>invalid user )?(?P<username>\S+) "
    r"from (?P<source_ip>\S+) port \d+ ssh2$"
)

def parse_timestamp(timestamp_text: str, year: int | None = None) -> datetime:
    # Syslog timestamps have no year, so use the current year unless told otherwise.
    if year is None:
        year = datetime.now().year

    return datetime.strptime(
        f"{year} {timestamp_text}",
        "%Y %b %d %H:%M:%S",
    )

def parse_line(line: str, year: int | None = None) -> AuthEvent | None:
    match = AUTH_PATTERN .match(line.strip())

    if match is None:
        return None

    try:
        timestamp = parse_timestamp(match.group("timestamp"), year=year)
    except ValueError:
        # Bad date in the log line: skip it instead of crashing.
        return None

    return AuthEvent(
        timestamp=timestamp,
        username=match.group("username"),
        source_ip=match.group("source_ip"),
        result=match.group("result").lower(),
        invalid_user=bool(match.group("invalid")),
    )  