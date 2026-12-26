# SSH Brute Force Detector

This is a small Python project I built while learning cybersecurity.

SSH is a way to log in to a server from far away. Attackers often try to
guess the password by trying again and again. This is called a brute-force
attack.

This tool reads an SSH log file and looks for that pattern. If one IP
address fails to log in many times in a short time, the tool shows an alert.

> **Important:** This tool is safe to run. It does not block anyone and it
> does not change your computer. It only *prints* the firewall command that
> a person could run later. This is called a "dry run".

## What the tool does

- Reads SSH login lines from a log file.
- Looks for failed logins.
- Alerts if one IP fails 5 times within 10 minutes.
- Has an allowlist. An allowlist is a list of trusted IPs, like your home
  network. Trusted IPs can still alert, but the tool will never suggest
  blocking them.
- Saves alerts in a file called `alerts.jsonl`, so you can check them later.
- Does not save the same alert again and again. It waits 1 hour before
  saving a new alert for the same IP.
- Suggests what to do next:
  - Trusted IP: just watch it.
  - Untrusted IP with 5 or more failures: slow it down (rate-limit).
  - Untrusted IP with 10 or more failures: block it.
- Can watch a log file and react when new lines are added.
- Checks that an IP is real before putting it in a command. This stops
  bad log text from becoming a dangerous command.

## What you need

- Python 3.10 or newer.
- Nothing else to install. The tool only uses Python's built-in tools.

## How to run it

Run it once with the sample log:

```powershell
python .\detector.py
```

You should see an alert like this:

```text
Alerts: 1
ALERT: 203.0.113.45 failed 6 times
  First seen: 2026-12-21 10:00:05
  Last seen: 2026-12-21 10:01:20
  Usernames tried: admin, root, ubuntu
  Trusted IP: no
  Response: rate_limit
  Dry run only, would run: sudo ufw limit from 203.0.113.45 to any port 22 proto tcp
```

This means: the IP `203.0.113.45` failed 6 times, tried the usernames
admin, root, and ubuntu, and is not trusted. The tool suggests slowing it
down. It does not run the command.

Watch a log file for new lines:

```powershell
python .\detector.py --log samples\auth.log --watch
```

Press `Ctrl+C` to stop watching.

Use your own log file or change the rule:

```powershell
python .\detector.py --log C:\path\to\auth.log --threshold 3 --window-minutes 5
```

`--threshold 3` means "alert after 3 failures".
`--window-minutes 5` means "those failures must happen within 5 minutes".

See all options:

```powershell
python .\detector.py --help
```

## Settings

Settings are in the `config.json` file:

```json
{
  "threshold": 5,
  "window_minutes": 10,
  "allowlist": ["192.168.1.0/24"],
  "alert_file": "alerts.jsonl",
  "cooldown_minutes": 60,
  "poll_seconds": 2
}
```

In simple words:

- `threshold`: how many failures before an alert.
- `window_minutes`: how fast those failures must happen.
- `allowlist`: trusted IPs or networks that must never be blocked.
- `alert_file`: where alerts are saved.
- `cooldown_minutes`: how long to wait before saving the same IP again.
- `poll_seconds`: in watch mode, how often to check for new lines.

If the config file is missing, the tool uses safe default settings.
Options you type in the command, like `--threshold 3`, win over the file.

## Saved alerts

Each saved alert is one line in `alerts.jsonl`:

```json
{"alert_type": "ssh_brute_force", "source_ip": "203.0.113.45", "failure_count": 6, "first_seen": "2026-12-21T10:00:05", "last_seen": "2026-12-21T10:01:20", "usernames": ["admin", "root", "ubuntu"], "trusted": false}
```

## Tuning the rule

The rule has two numbers: how many failures, and how fast.

- Small threshold or long window: catches more attacks, but a person who
  types their password wrong a few times may also alert. This is called a
  false positive.
- Big threshold or short window: fewer false alerts, but a slow attacker
  may not alert. This is called a false negative.

There is no perfect number. Start with 5 failures in 10 minutes, look at
the alerts, then adjust.

## What this tool cannot do yet

- A very slow attack may stay under the rule and not alert.
- It checks one IP at a time. An attack from many IPs at once may be missed.
- It only reads password login lines. Key-based login lines are ignored.
- Log timestamps have no year and no timezone, so the tool uses the
  current year.
- If many failures are followed by a success from the same IP, the
  attacker may have guessed the password. Check that right away. Do not
  just block the IP and forget it.

## Ways to protect SSH

This tool only detects. A real server also needs protection, for example:

- Use SSH keys instead of passwords where possible.
- Turn on MFA (a second check after the password).
- Put SSH behind a VPN, so the whole internet cannot reach it.
- Use a tool like fail2ban to slow down or block attackers.
- Keep the server updated.

## Run the tests

```powershell
python -m unittest discover -s tests -v
```

There are 43 tests. They check the log reader, the detection rule, the
allowlist, saved alerts, the dry-run commands, watch mode, settings, and
full example stories.

## Project files

```text
detector.py     Starts the tool
cli.py          Reads the options you type, like --watch
config.py       Loads settings from config.json
parser.py       Reads SSH log lines
detection.py    Decides if failures look like an attack
alert_log.py    Saves alerts to alerts.jsonl
response.py     Decides: watch, slow down, or block (dry run only)
monitor.py      Watches a log file for new lines
samples/        Example log files
tests/          Tests
```

## What I learned

- How SSH logs look and how to read them with Python.
- How a detection rule works: a number of failures plus a time window.
- Why trusted IPs must never be blocked by mistake.
- Why alerts should be saved, and why duplicate alerts are a problem.
- Why user input from a log file must be checked before it goes into a
  command.
- How watch mode works, including log rotation (when the server starts a
  new log file).