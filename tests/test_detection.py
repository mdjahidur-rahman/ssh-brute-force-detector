import unittest
from datetime import datetime, timedelta
from detection import detect_brute_force, is_trusted # type: ignore
from parser import AuthEvent # type: ignore


def make_event(minute: int, username: str = "root", source_ip: str = "203.0.113.45", result: str = "failed") -> AuthEvent:
    # Build one fake auth event for detection tests.
    return AuthEvent(
        timestamp=datetime(2026, 12, 21, 10, 0) + timedelta(minutes=minute),
        username=username,
        source_ip=source_ip,
        result=result,
        invalid_user=False,
    )


class TestDetectBruteForce(unittest.TestCase):
    def test_five_failures_create_alert(self):
        events = [make_event(minute) for minute in range(5)]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].source_ip, "203.0.113.45")
        self.assertEqual(alerts[0].failure_count, 5)

    def test_four_failures_do_not_create_alert(self):
        events = [make_event(minute) for minute in range(4)]

        alerts = detect_brute_force(events)

        self.assertEqual(alerts, [])

    def test_accepted_logins_do_not_count(self):
        events = [make_event(minute, result="accepted") for minute in range(6)]

        alerts = detect_brute_force(events)

        self.assertEqual(alerts, [])

    def test_failures_spread_out_do_not_create_alert(self):
        # Five failures, but never five inside one 10-minute window.
        events = [make_event(minute) for minute in (0, 3, 6, 9, 12)]

        alerts = detect_brute_force(events)

        self.assertEqual(alerts, [])

    def test_failures_exactly_at_window_edge_create_alert(self):
        # First and last failure are exactly 10 minutes apart: still one window.
        events = [make_event(minute) for minute in (0, 2, 4, 6, 10)]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failure_count, 5)
    
    def test_trusted_ip_alert_is_marked_trusted(self):
        # A trusted IP still alerts, but the alert is marked trusted.
        events = [make_event(minute) for minute in range(5)]

        alerts = detect_brute_force(events, allowlist=["203.0.113.45"])

        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0].trusted)

    def test_trusted_network_range_is_marked_trusted(self):
        # A whole trusted network range should also match.
        events = [make_event(minute) for minute in range(5)]

        alerts = detect_brute_force(events, allowlist=["203.0.113.0/24"])

        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0].trusted)

    def test_untrusted_ip_alert_is_not_trusted(self):
        # An IP outside the allowlist stays untrusted.
        events = [make_event(minute) for minute in range(5)]

        alerts = detect_brute_force(events, allowlist=["192.168.1.0/24"])

        self.assertEqual(len(alerts), 1)
        self.assertFalse(alerts[0].trusted)

    def test_bad_source_ip_is_never_trusted(self):
        self.assertFalse(is_trusted("not-an-ip", ["192.168.1.0/24"]))

    def test_bad_allowlist_entry_is_skipped(self):
        self.assertTrue(is_trusted("192.168.1.25", ["bad-entry", "192.168.1.0/24"]))


if __name__ == "__main__":
    unittest.main()