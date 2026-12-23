import unittest
from datetime import datetime

from parser import parse_line # type: ignore


class TestParseLine(unittest.TestCase):
    def test_failed_login_for_valid_user(self):
        event = parse_line(
            "Dec 21 10:00:20 webserver01 sshd[2202]: "
            "Failed password for root from 203.0.113.45 port 44321 ssh2"
        )

        self.assertIsNotNone(event)
        self.assertEqual(event.timestamp, datetime(2026, 12, 21, 10, 0, 20))
        self.assertEqual(event.username, "root")
        self.assertEqual(event.source_ip, "203.0.113.45")
        self.assertEqual(event.result, "failed")
        self.assertFalse(event.invalid_user)

    def test_failed_login_for_invalid_user(self):
        event = parse_line(
            "Dec 21 10:00:05 webserver01 sshd[2201]: "
            "Failed password for invalid user admin "
            "from 203.0.113.45 port 44320 ssh2"
        )

        self.assertIsNotNone(event)
        self.assertEqual(event.username, "admin")
        self.assertEqual(event.source_ip, "203.0.113.45")
        self.assertEqual(event.result, "failed")
        self.assertTrue(event.invalid_user)

    def test_non_ssh_line_returns_none(self):
        event = parse_line(
            "Dec 21 09:00:01 webserver01 CRON[1234]: "
            "(root) CMD (/usr/bin/true)"
        )

        self.assertIsNone(event)

    def test_accepted_login(self):
        # A successful login should become an event with result="accepted".
        event = parse_line(
            "Dec 21 09:01:10 webserver01 sshd[2101]: "
            "Accepted password for jahid from 192.168.1.25 port 51234 ssh2",
            year=2026,
        )

        self.assertIsNotNone(event)
        self.assertEqual(event.timestamp, datetime(2026, 12, 21, 9, 1, 10))
        self.assertEqual(event.username, "jahid")
        self.assertEqual(event.source_ip, "192.168.1.25")
        self.assertEqual(event.result, "accepted")
        self.assertFalse(event.invalid_user)

    def test_malformed_timestamp_returns_none(self):
        # A bad date should be skipped, not crash the parser.
        event = parse_line(
            "Dec 99 10:00:20 webserver01 sshd[2202]: "
            "Failed password for root from 203.0.113.45 port 44321 ssh2",
            year=2026,
        )

        self.assertIsNone(event)

    def test_truncated_line_returns_none(self):
        # An incomplete SSH line should be skipped, not crash the parser.
        event = parse_line(
            "Dec 21 10:00:20 webserver01 sshd[2202]: Failed password for root",
            year=2026,
        )

        self.assertIsNone(event)


if __name__ == "__main__":
    unittest.main()