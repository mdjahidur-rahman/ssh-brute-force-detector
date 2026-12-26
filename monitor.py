from pathlib import Path
import time


def read_new_lines(log_file: Path, offset: int) -> tuple[list[str], int]:
    if not log_file.exists():
        return [], 0

    file_size = log_file.stat().st_size

    if file_size < offset:
        offset = 0

    with log_file.open("r", encoding="utf-8", errors="replace") as file:
        file.seek(offset)
        lines = file.readlines()
        new_offset = file.tell()

    return lines, new_offset

def watch_log(log_file: Path, handle_lines, poll_seconds: float = 2.0, max_checks: int | None = None) -> None:
    offset = 0
    checks = 0

    while True:
        lines, offset = read_new_lines(log_file, offset)

        if lines:
            handle_lines(lines)

        checks += 1

        if max_checks is not None and checks >= max_checks:
            break

        time.sleep(poll_seconds)