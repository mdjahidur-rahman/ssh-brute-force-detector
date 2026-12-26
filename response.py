import ipaddress

from detection import Alert # type: ignore


def decide_response(alert: Alert) -> str:
    if alert.trusted:
        return "monitor"

    if alert.failure_count >= 10:
        return "block"

    return "rate_limit"


def build_firewall_command(alert: Alert) -> str | None:
    action = decide_response(alert)

    if action == "monitor":
        return None

    try:
        address = ipaddress.ip_address(alert.source_ip)
    except ValueError:
        return None

    if action == "block":
        return f"sudo ufw deny from {address} to any port 22 proto tcp"

    return f"sudo ufw limit from {address} to any port 22 proto tcp"