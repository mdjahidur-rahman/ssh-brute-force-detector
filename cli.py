import argparse
import sys
from datetime import timedelta
from pathlib import Path

from alert_log import write_new_alerts
from config import load_config, validate_config
from detection import detect_brute_force
from monitor import watch_log
from parser import parse_line
from response import build_firewall_command, decide_response


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Detect SSH brute-force login patterns in an auth log."
    )
    parser.add_argument("--log", default="samples/auth.log", help="Path to the SSH auth log")
    parser.add_argument("--config", default="config.json", help="Path to the config file")
    parser.add_argument("--threshold", type=int, help="Failures needed to alert")
    parser.add_argument("--window-minutes", type=float, help="Detection window in minutes")
    parser.add_argument("--alert-file", help="Path to the JSON Lines alert file")
    parser.add_argument("--watch", action="store_true", help="Keep watching for new log lines")
    return parser.parse_args(argv)


def apply_overrides(config, args):
    if args.threshold is not None:
        config["threshold"] = args.threshold

    if args.window_minutes is not None:
        config["window_minutes"] = args.window_minutes

    if args.alert_file is not None:
        config["alert_file"] = args.alert_file

    validate_config(config)
    return config


def print_alert(alert):
    action = decide_response(alert)
    command = build_firewall_command(alert)

    print(f"ALERT: {alert.source_ip} failed {alert.failure_count} times")
    print(f"  First seen: {alert.first_seen}")
    print(f"  Last seen: {alert.last_seen}")
    print(f"  Usernames tried: {', '.join(alert.usernames)}")
    print(f"  Trusted IP: {'yes (never block)' if alert.trusted else 'no'}")
    print(f"  Response: {action}")

    if command is not None:
        print(f"  Dry run only, would run: {command}")
    elif alert.trusted:
        print("  Dry run only: no firewall command for a trusted IP")
    else:
        print("  Dry run only: no firewall command, IP was not valid")


def process_lines(lines, events, config, show_events=False):
    for line in lines:
        event = parse_line(line)

        if event is not None:
            events.append(event)

            if show_events:
                print(f"New event: {event.result} login for {event.username} from {event.source_ip}")

    events.sort(key=lambda event: event.timestamp)

    alerts = detect_brute_force(
        events,
        threshold=config["threshold"],
        window=timedelta(minutes=config["window_minutes"]),
        allowlist=config["allowlist"],
    )

    print(f"Alerts: {len(alerts)}")

    for alert in alerts:
        print_alert(alert)

    alert_file = Path(config["alert_file"])
    saved = write_new_alerts(
        alerts,
        alert_file,
        cooldown=timedelta(minutes=config["cooldown_minutes"]),
    )
    print(f"Alerts saved to {alert_file}: {saved}")

    return alerts


def run_once(args, config):
    log_file = Path(args.log)

    if not log_file.exists():
        print(f"Error: log file not found: {log_file}", file=sys.stderr)
        return 2

    lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
    ssh_lines = 0

    for line in lines:
        if "sshd" in line:
            ssh_lines += 1

    print(f"Log file: {log_file}")
    print(f"Total lines: {len(lines)}")
    print(f"Total SSH entries: {ssh_lines}")

    events = []
    process_lines(lines, events, config)
    print(f"Auth events: {len(events)}")
    return 0


def run_watch(args, config):
    log_file = Path(args.log)
    events = []

    def handle_lines(lines):
        process_lines(lines, events, config, show_events=True)

    print(f"Watching {log_file}. Press Ctrl+C to stop.")

    try:
        watch_log(log_file, handle_lines, poll_seconds=config["poll_seconds"])
    except KeyboardInterrupt:
        print("\nStopped watching.")

    return 0


def main(argv=None):
    args = parse_args(argv)

    try:
        config = load_config(Path(args.config))
        config = apply_overrides(config, args)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    if args.watch:
        return run_watch(args, config)

    return run_once(args, config)


if __name__ == "__main__":
    raise SystemExit(main())