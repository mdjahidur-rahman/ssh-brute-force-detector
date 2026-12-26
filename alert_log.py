import json
from datetime import datetime, timedelta
from pathlib import Path

from detection import Alert # type: ignore


def alert_to_record(alert: Alert) -> dict:
    return {
        "alert_type": "ssh_brute_force",
        "source_ip": alert.source_ip,
        "failure_count": alert.failure_count,
        "first_seen": alert.first_seen.isoformat(),
        "last_seen": alert.last_seen.isoformat(),
        "usernames": list(alert.usernames),
        "trusted": alert.trusted,
    }


def write_alerts(alerts: list[Alert], alert_file: Path) -> int:
    written = 0

    with alert_file.open("a", encoding="utf-8") as file:
        for alert in alerts:
            record = alert_to_record(alert)
            file.write(json.dumps(record) + "\n")
            written += 1

    return written

def load_alert_records(alert_file: Path) -> list[dict]:
    if not alert_file.exists():
        return []

    records = []
    lines = alert_file.read_text(encoding="utf-8").splitlines()

    for line in lines:
        if line.strip() == "":
            continue

        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    return records


def is_duplicate_alert(alert: Alert, existing_records: list[dict], cooldown: timedelta) -> bool:
    for record in existing_records:
        if record.get("source_ip") != alert.source_ip:
            continue

        try:
            previous_last_seen = datetime.fromisoformat(record["last_seen"])
        except (KeyError, TypeError, ValueError):
            continue

        time_difference = alert.last_seen - previous_last_seen

        if timedelta(0) <= time_difference < cooldown:
            return True

    return False


def write_new_alerts(
    alerts: list[Alert],
    alert_file: Path,
    cooldown: timedelta = timedelta(hours=1),
) -> int:
    existing_records = load_alert_records(alert_file)
    new_alerts = []

    for alert in alerts:
        if not is_duplicate_alert(alert, existing_records, cooldown):
            new_alerts.append(alert)

    return write_alerts(new_alerts, alert_file)