import tempfile
import unittest
from pathlib import Path

from monitor import read_new_lines, watch_log # type: ignore


class TestReadNewLines(unittest.TestCase):
    def test_reads_only_new_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            log_file = Path(folder) / "auth.log"
            log_file.write_text("first line\nsecond line\n", encoding="utf-8")

            lines, offset = read_new_lines(log_file, 0)

            with log_file.open("a", encoding="utf-8") as file:
                file.write("third line\n")

            new_lines, new_offset = read_new_lines(log_file, offset)

        self.assertEqual(lines, ["first line\n", "second line\n"])
        self.assertEqual(new_lines, ["third line\n"])
        self.assertGreater(new_offset, offset)

    def test_no_new_lines_returns_empty_list(self):
        with tempfile.TemporaryDirectory() as folder:
            log_file = Path(folder) / "auth.log"
            log_file.write_text("only line\n", encoding="utf-8")

            lines, offset = read_new_lines(log_file, 0)
            new_lines, new_offset = read_new_lines(log_file, offset)

        self.assertEqual(new_lines, [])
        self.assertEqual(new_offset, offset)

    def test_rotated_smaller_file_starts_from_beginning(self):
        with tempfile.TemporaryDirectory() as folder:
            log_file = Path(folder) / "auth.log"
            log_file.write_text("a much longer first line\nsecond line\n", encoding="utf-8")

            lines, offset = read_new_lines(log_file, 0)

            log_file.write_text("new log\n", encoding="utf-8")

            new_lines, new_offset = read_new_lines(log_file, offset)

        self.assertEqual(new_lines, ["new log\n"])

    def test_missing_file_returns_empty_and_zero_offset(self):
        with tempfile.TemporaryDirectory() as folder:
            log_file = Path(folder) / "missing.log"

            lines, offset = read_new_lines(log_file, 100)

        self.assertEqual(lines, [])
        self.assertEqual(offset, 0)

    def test_watch_log_hands_new_lines_to_handler(self):
        received = []

        with tempfile.TemporaryDirectory() as folder:
            log_file = Path(folder) / "auth.log"
            log_file.write_text("first line\nsecond line\n", encoding="utf-8")

            watch_log(log_file, received.extend, poll_seconds=0, max_checks=2)

        self.assertEqual(received, ["first line\n", "second line\n"])


if __name__ == "__main__":
    unittest.main()