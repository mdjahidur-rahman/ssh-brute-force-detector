from pathlib import Path
from parser import parse_line # type: ignore

LOG_File = Path("samples/auth.log")

def main(): 
    if LOG_File.exists():
        print(f"Log file found at: {LOG_File.resolve()}")
    else:
        print(f"Log file not found at: {LOG_File.resolve()}")

    total_lines = 0
    total_ssh = 0
    failed_events = []

    with LOG_File.open("r", encoding="utf-8") as file:
        for line in file:
            total_lines += 1
            if "sshd" in line:
                total_ssh += 1

            event = parse_line(line)
            if event is not None:
                failed_events.append(event)

    print(f"Total lines: {total_lines}")
    print(f"Total SSH entries: {total_ssh}")
    print()
    print(f"Failed login events: {len(failed_events)}")
    for event in failed_events:
        print(event)

if __name__ == "__main__":
    main()
    