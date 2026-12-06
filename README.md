# SSH Brute-Force Detector

A lightweight Python tool that parses SSH authentication logs to extract login activity and, in later stages, detect brute-force attempts.

Built as a learning project for SOC detection engineering.

## Status

Early development. The log parser is working; detection logic is not implemented yet.

## Features

- Parses OpenSSH `auth.log` lines (`Failed password` / `Accepted`)
- Extracts source IP, username, authentication status and whether the user is valid
- Validates the extracted IP with Python's `ipaddress` module
- Discards non-SSH, non-login and malformed lines instead of crashing

## Requirements

- Developed and tested on Python 3.14.10
- Standard library only (no external dependencies)

## Usage

Run from the project root:

```bash
python main.py
```

By default it reads `samples/auth_sample.log`. Change `LOG_FILE` in the script to analyze another file.

## Example output

```python
{'timestamp': datetime.datetime(2026, 11, 19, 10, 23, 45), 'status': 'failed', 'valid_user': True, 'user': 'root', 'ip': '203.0.113.5'}
{'timestamp': datetime.datetime(2026, 11, 19, 10, 23, 47), 'status': 'failed', 'valid_user': False, 'user': 'admin', 'ip': '203.0.113.5'}
```
Timestamps are shown as Python `datetime(year, month, day, hour, minute, second)`.


## Sample data

`samples/auth_sample.log` contains synthetic SSH log lines, including edge cases (malicious usernames, malformed lines, non-login events). All IPs belong to ranges reserved for documentation (RFC 5737) or are public DNS servers. No real data is included.

## Design decisions

- **Two-sided anchors.** The username is attacker-controlled, so the parser anchors on the first `for` (written by sshd) and on the **last** `from` (the attacker cannot control what comes after the IP). Everything between them is treated as the username.
- **IP validation.** The captured IP is checked with `ipaddress.ip_address()`. This confirms the format, not that the IP is truthful.
- **Untrusted text.** The `user` field is never used to locate other fields.
- **Fail safe.** `parse_line` returns `None` for anything it cannot parse, rather than raising.

## Known limitations

- Syslog timestamps have no year, so the year will be assumed.
- A valid user literally named `invalid user x` would be classified as invalid.
- Usernames containing spaces are joined back with a single space, so the original spacing is not preserved.
- The `user` field is attacker-controlled text and must be sanitized before use in reports, shell commands or queries.
- Only the OpenSSH text format in `auth.log` is supported (not `journald` or `/var/log/secure` variants).
- Lines discarded as malformed are currently dropped silently.

## Roadmap

- [x] Parse SSH log lines: status, IP, user
- [x] Parser hardening: two-sided anchors + IP validation
- [x] Read events from a log file
- [X] Parse timestamps
- [ ] Count failed attempts per IP
- [ ] Sliding time window (X failures within Y seconds)
- [ ] Detect successful login after repeated failures
- [ ] JSON alert output
- [ ] Unit tests (pytest)
- [ ] Sigma rule version of the detection, mapped to MITRE ATT&CK T1110

## License

MIT