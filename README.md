# SSH Brute-Force Detector

A lightweight Python tool that parses OpenSSH authentication logs and detects brute-force attempts using a sliding time window.

Built as a learning project for SOC detection engineering.

## Status

Working prototype with a command-line interface. The parser, the detector and the CLI are implemented; automated tests and JSON output are still pending.

## Features

- Parses OpenSSH `auth.log` lines (`Failed password` / `Accepted`)
- Extracts timestamp, source IP, username, authentication status and whether the user is valid
- Validates the extracted IP with Python's `ipaddress` module
- Discards non-SSH, non-login and malformed lines instead of crashing
- Detects brute force: N failed logins from one IP within a time window (medium severity)
- Detects a successful login from an IP already flagged for brute force (critical severity)
- Raises a single alert per IP instead of repeating it on every extra failure
- Configurable thresholds from the command line, with input validation
- Exits with a clear error message if the log file is missing or unreadable

## Requirements

- Developed and tested on Python 3.14.10
- Standard library only (no external dependencies)

## Usage

Run from the project root:

```bash
python main.py [logfile] [-m MAX_ATTEMPTS] [-w WINDOW]
```

| Argument | Description | Default |
|---|---|---|
| `logfile` | Path to the auth log (optional) | `samples/auth_sample.log` |
| `-m`, `--max-attempts` | Failed attempts that trigger an alert | `5` |
| `-w`, `--window` | Time window in seconds | `60` |

Examples:

```bash
python main.py                                # sample log, default thresholds
python main.py /var/log/auth.log -m 3 -w 30   # custom log and thresholds
python main.py --help
```

Both thresholds must be integers greater than or equal to 1; invalid values are rejected with an error message (exit code 2). A missing or unreadable file exits with code 1. Reading `/var/log/auth.log` usually requires elevated permissions (root or the `adm` group).

## Example output

With the included sample file and default thresholds, the detector prints two alerts:

```python
{'type': 'bruteforce', 'severity': 'medium', 'ip': '203.0.113.5', 'timestamp': datetime.datetime(2026, 11, 19, 10, 23, 53), 'failures_in_window': 5}
{'type': 'success_after_bruteforce', 'severity': 'critical', 'ip': '203.0.113.5', 'user': 'root', 'timestamp': datetime.datetime(2026, 11, 19, 10, 24, 10)}
```

Timestamps are shown as Python `datetime(year, month, day, hour, minute, second)`. The year is taken from the system clock, so it may differ on your machine.

## Sample data

`samples/auth_sample.log` contains synthetic SSH log lines, including edge cases (malicious usernames, malformed lines, non-login events). All IPs belong to ranges reserved for documentation (RFC 5737) or are public DNS servers. No real data is included.

## How detection works

1. `parse_line` turns each log line into an event (a dict) or `None`.
2. `read_events` reads the file and yields one event at a time.
3. `detect_bruteforce` keeps, per IP, a queue of failure timestamps. Timestamps older than the time window are removed on every new failure. When the queue reaches the maximum number of attempts, the IP is flagged and a medium alert is raised.
4. A successful login from a flagged IP raises a critical alert.

## Design decisions

- **Two-sided anchors.** The username is attacker-controlled, so the parser anchors on the first `for` (written by sshd) and on the **last** `from` (the attacker cannot control what comes after the IP). Everything between them is treated as the username.
- **IP validation.** The captured IP is checked with `ipaddress.ip_address()`. This confirms the format, not that the IP is truthful.
- **Untrusted text.** The `user` field is never used to locate other fields.
- **Fail safe parsing.** `parse_line` returns `None` for anything it cannot parse, rather than raising.
- **Fail loud on I/O.** A missing or unreadable file stops the program with an error instead of looking like "no attacks found".
- **Memory outside the loop.** The per-IP queues and the set of flagged IPs live outside the event loop so they persist between events.
- **Configurable detector.** `detect_bruteforce` receives its thresholds as parameters (the constants are only defaults), which keeps it independent of the CLI and easy to test.
- **Validated arguments.** Thresholds go through a custom `argparse` type that rejects zero, negative and non-numeric values.

## Known limitations

Parser:

- Syslog timestamps have no year, so the current system year is assumed. Old logs, or a log that crosses New Year, get wrong dates.
- Month parsing (`%b`) depends on the system locale.
- A valid user literally named `invalid user x` would be classified as invalid.
- Usernames containing spaces are joined back with a single space, so the original spacing is not preserved.
- Only the OpenSSH text format in `auth.log` is supported (not `journald` or `/var/log/secure` variants).
- Lines discarded as malformed are dropped silently.
- Invalid UTF-8 bytes in the log are not handled and can stop the analysis with a decoding error.

Detector:

- Events must arrive in chronological order.
- A flagged IP never expires, so a successful login days later is still reported as critical.
- Only single-IP attacks are detected. Low-and-slow attacks, distributed attacks and password spraying are not covered.
- A legitimate user who fails 5 times and then succeeds triggers a false positive.

Output:

- The `user` field is attacker-controlled text. It is printed as-is, so control characters could affect the terminal, and it must be sanitized before use in reports, shell commands or queries.

## Roadmap

- [x] Parse SSH log lines: status, IP, user
- [x] Parser hardening: two-sided anchors + IP validation
- [x] Read events from a log file
- [x] Parse timestamps
- [x] Count failed attempts per IP
- [x] Sliding time window (X failures within Y seconds)
- [x] Detect successful login after repeated failures
- [x] Command-line arguments (`argparse`) with input validation
- [ ] Unit tests (pytest)
- [ ] `--verbose` flag: show parsed events, then the alerts at the end
- [ ] JSON alert output
- [ ] Handle invalid UTF-8 in logs
- [ ] Expiry for flagged IPs
- [ ] Password spraying detection (one IP, many users)
- [ ] Sigma rule version of the detection, mapped to MITRE ATT&CK T1110

## License

MIT