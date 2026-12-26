import unittest
from datetime import datetime

from detection import Alert
from response import build_firewall_command, decide_response


def make_alert(source_ip="203.0.113.45", failure_count=6, trusted=False):
    return Alert(
        source_ip=source_ip,
        failure_count=failure_count,
        first_seen=datetime(2026, 12, 21, 10, 0, 5),
        last_seen=datetime(2026, 12, 21, 10, 1, 20),
        usernames=("root",),
        trusted=trusted,
    )


class TestResponse(unittest.TestCase):
    def test_trusted_ip_is_monitor_only(self):
        alert = make_alert(trusted=True, failure_count=20)

        self.assertEqual(decide_response(alert), "monitor")
        self.assertIsNone(build_firewall_command(alert))

    def test_six_failures_rate_limit(self):
        alert = make_alert(failure_count=6)

        self.assertEqual(decide_response(alert), "rate_limit")
        self.assertEqual(
            build_firewall_command(alert),
            "sudo ufw limit from 203.0.113.45 to any port 22 proto tcp",
        )

    def test_ten_failures_block(self):
        alert = make_alert(failure_count=10)

        self.assertEqual(decide_response(alert), "block")
        self.assertEqual(
            build_firewall_command(alert),
            "sudo ufw deny from 203.0.113.45 to any port 22 proto tcp",
        )

    def test_command_injection_ip_is_refused(self):
        alert = make_alert(source_ip="203.0.113.45; rm -rf /", failure_count=20)

        self.assertIsNone(build_firewall_command(alert))

    def test_invalid_ip_is_refused(self):
        alert = make_alert(source_ip="not-an-ip", failure_count=20)

        self.assertIsNone(build_firewall_command(alert))


if __name__ == "__main__":
    unittest.main()