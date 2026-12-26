import unittest

from cli import apply_overrides, main, parse_args
from config import DEFAULT_CONFIG


class TestCli(unittest.TestCase):
    def test_default_arguments(self):
        args = parse_args([])

        self.assertEqual(args.log, "samples/auth.log")
        self.assertEqual(args.config, "config.json")
        self.assertIsNone(args.threshold)
        self.assertFalse(args.watch)

    def test_watch_and_threshold_arguments(self):
        args = parse_args(["--watch", "--threshold", "3", "--log", "samples/watch_auth.log"])

        self.assertTrue(args.watch)
        self.assertEqual(args.threshold, 3)
        self.assertEqual(args.log, "samples/watch_auth.log")

    def test_cli_overrides_config(self):
        config = dict(DEFAULT_CONFIG)
        args = parse_args(["--threshold", "3", "--window-minutes", "5"])

        result = apply_overrides(config, args)

        self.assertEqual(result["threshold"], 3)
        self.assertEqual(result["window_minutes"], 5)

    def test_missing_log_returns_exit_code_2(self):
        result = main(["--log", "samples/does-not-exist.log"])

        self.assertEqual(result, 2)


if __name__ == "__main__":
    unittest.main()