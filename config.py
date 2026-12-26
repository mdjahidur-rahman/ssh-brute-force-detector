import json
from pathlib import Path


DEFAULT_CONFIG = {
    "threshold": 5,
    "window_minutes": 10,
    "allowlist": ["192.168.1.0/24"],
    "alert_file": "alerts.jsonl",
    "cooldown_minutes": 60,
    "poll_seconds": 2,
}


def load_config(config_file: Path) -> dict:
    config = dict(DEFAULT_CONFIG)
    config["allowlist"] = list(DEFAULT_CONFIG["allowlist"])

    if not config_file.exists():
        return config

    try:
        loaded = json.loads(config_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON in {config_file}: {error}") from error

    if not isinstance(loaded, dict):
        raise ValueError(f"Config in {config_file} must be a JSON object")

    for key, value in loaded.items():
        if key in config:
            config[key] = value

    validate_config(config)
    return config


def validate_config(config: dict) -> None:
    if not isinstance(config["threshold"], int) or isinstance(config["threshold"], bool):
        raise ValueError("threshold must be a whole number")

    if config["threshold"] < 1:
        raise ValueError("threshold must be at least 1")

    if config["window_minutes"] <= 0:
        raise ValueError("window_minutes must be greater than 0")

    if not isinstance(config["allowlist"], list):
        raise ValueError("allowlist must be a list")

    for entry in config["allowlist"]:
        if not isinstance(entry, str):
            raise ValueError("allowlist entries must be text")

    if config["cooldown_minutes"] < 0:
        raise ValueError("cooldown_minutes cannot be negative")

    if config["poll_seconds"] <= 0:
        raise ValueError("poll_seconds must be greater than 0")