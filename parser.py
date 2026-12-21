import re

from dataclasses import dataclass

@dataclass
class AuthEvent:
    timestamp: str
    username: str
    source_ip: str
    result: str = 'failed'
    invalid_user: bool = False

FAILED_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: Failed password for "
    r"(?P<invalid>invalid user )?(?P<username>\S+) "
    r"from (?P<source_ip>\S+) port \d+ ssh2$"
)

def parse_line(line: str) -> AuthEvent | None:
    match = FAILED_PATTERN.match(line.strip())

    if match is None:
        return None

    return AuthEvent(
        timestamp=match.group("timestamp"),
        username=match.group("username"),
        source_ip=match.group("source_ip"),
        invalid_user=match.group("invalid") is not None,
    )   