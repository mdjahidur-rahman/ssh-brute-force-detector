import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from alert_log import alert_to_record, write_alerts, write_new_alerts # type: ignore
from detection import Alert # type: ignore


def make_alert(last_seen=datetime(2026, 12, 21, 10, 1, 20)):
    return Alert(
        source_ip="203.0.113.45",
        failure_count=6,
        first_seen=datetime(2026, 12, 21, 10, 0, 5),
        last_seen=last_seen,
        usernames=("admin", "root", "ubuntu"),
        trusted=False,
    )


class TestAlertLog(unittest.TestCase):
    def test_alert_to_record(self):
        record = alert_to_record(make_alert())

        self.assertEqual(record["alert_type"], "ssh_brute_force")
        self.assertEqual(record["source_ip"], "203.0.113.45")
        self.assertEqual(record["failure_count"], 6)
        self.assertEqual(record["first_seen"], "2026-12-21T10:00:05")
        self.assertEqual(record["usernames"], ["admin", "root", "ubuntu"])
        self.assertFalse(record["trusted"])

    def test_write_alerts_appends_json_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            alert_file = Path(folder) / "alerts.jsonl"

            written_first = write_alerts([make_alert()], alert_file)
            written_second = write_alerts([make_alert()], alert_file)

            lines = alert_file.read_text(encoding="utf-8").splitlines()

        self.assertEqual(written_first, 1)
        self.assertEqual(written_second, 1)
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["source_ip"], "203.0.113.45")

    def test_duplicate_alert_inside_cooldown_is_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            alert_file = Path(folder) / "alerts.jsonl"

            first = write_new_alerts([make_alert()], alert_file)
            second = write_new_alerts([make_alert()], alert_file)

            lines = alert_file.read_text(encoding="utf-8").splitlines()

        self.assertEqual(first, 1)
        self.assertEqual(second, 0)
        self.assertEqual(len(lines), 1)

    def test_alert_after_cooldown_is_written(self):
        with tempfile.TemporaryDirectory() as folder:
            alert_file = Path(folder) / "alerts.jsonl"
            later_alert = make_alert(last_seen=datetime(2026, 12, 21, 11, 30, 0))

            first = write_new_alerts([make_alert()], alert_file)
            second = write_new_alerts([later_alert], alert_file)

            lines = alert_file.read_text(encoding="utf-8").splitlines()

        self.assertEqual(first, 1)
        self.assertEqual(second, 1)
        self.assertEqual(len(lines), 2)

    def test_bad_line_in_alert_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            alert_file = Path(folder) / "alerts.jsonl"
            alert_file.write_text("this is not json\n", encoding="utf-8")

            written = write_new_alerts([make_alert()], alert_file)

            lines = alert_file.read_text(encoding="utf-8").splitlines()

        self.assertEqual(written, 1)
        self.assertEqual(len(lines), 2)


if __name__ == "__main__":
    unittest.main()