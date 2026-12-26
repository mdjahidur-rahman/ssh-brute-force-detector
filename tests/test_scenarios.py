import unittest
from pathlib import Path

from detection import detect_brute_force
from parser import parse_line
from response import build_firewall_command, decide_response


SCENARIO_FOLDER = Path("samples") / "scenarios"
ALLOWLIST = ["192.168.1.0/24"]


def load_alerts(file_name):
    log_file = SCENARIO_FOLDER / file_name
    lines = log_file.read_text(encoding="utf-8").splitlines()

    events = []
    for line in lines:
        event = parse_line(line, year=2026)

        if event is not None:
            events.append(event)

    return detect_brute_force(events, allowlist=ALLOWLIST)


class TestScenarios(unittest.TestCase):
    def test_normal_typos_do_not_alert(self):
        alerts = load_alerts("normal_typos.log")

        self.assertEqual(alerts, [])

    def test_sample_log_alerts_on_attacker(self):
        lines = Path("samples/auth.log").read_text(encoding="utf-8").splitlines()

        events = []
        for line in lines:
            event = parse_line(line, year=2026)

            if event is not None:
                events.append(event)

        alerts = detect_brute_force(events, allowlist=ALLOWLIST)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].source_ip, "203.0.113.45")
        self.assertEqual(alerts[0].failure_count, 6)
        self.assertEqual(decide_response(alerts[0]), "rate_limit")

    def test_trusted_burst_alerts_but_never_blocks(self):
        alerts = load_alerts("trusted_burst.log")

        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0].trusted)
        self.assertEqual(decide_response(alerts[0]), "monitor")
        self.assertIsNone(build_firewall_command(alerts[0]))

    def test_slow_attack_stays_under_window(self):
        alerts = load_alerts("slow_attack.log")

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()