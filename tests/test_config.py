import json
import tempfile
import unittest
from pathlib import Path

from config import DEFAULT_CONFIG, load_config


class TestLoadConfig(unittest.TestCase):
    def test_missing_file_returns_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            config = load_config(Path(folder) / "missing.json")

        self.assertEqual(config["threshold"], DEFAULT_CONFIG["threshold"])
        self.assertEqual(config["allowlist"], ["192.168.1.0/24"])

    def test_file_values_override_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "config.json"
            config_file.write_text(
                json.dumps({"threshold": 3, "window_minutes": 5}),
                encoding="utf-8",
            )

            config = load_config(config_file)

        self.assertEqual(config["threshold"], 3)
        self.assertEqual(config["window_minutes"], 5)
        self.assertEqual(config["cooldown_minutes"], 60)

    def test_invalid_json_raises_value_error(self):
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "config.json"
            config_file.write_text("this is not json", encoding="utf-8")

            with self.assertRaises(ValueError):
                load_config(config_file)

    def test_bad_threshold_raises_value_error(self):
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "config.json"
            config_file.write_text(
                json.dumps({"threshold": 0}),
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                load_config(config_file)


if __name__ == "__main__":
    unittest.main()