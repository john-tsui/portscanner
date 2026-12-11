# Public IP Common Port Scanner

A zero-dependency Python CLI tool that scans common TCP ports on a public IP address (or hostname), logs any open ports, and flags them as security concerns with severity ratings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).

> **Authorization Notice:** Only scan IP addresses and systems that you own or have explicit permission to assess.

## Features

- **Public IP Validation:** Verifies the target resolves to a globally routable public IP by default (`--allow-private` overrides this for local/private testing).
- **Common Port Coverage:** Scans 52 commonly targeted TCP ports (SSH, Telnet, FTP, SMB, RDP, VNC, Redis, MongoDB, Elasticsearch, Docker API, MySQL, PostgreSQL, HTTP/HTTPS, etc.), or custom port lists/ranges via `--ports`.
- **Security Concern Flagging:** Every open port is logged with its service name, severity level, and a security rationale.
- **File & JSON Reporting:** Logs to both stdout and `port_scan.log` by default, with optional structured JSON output (`--json-out`) and CI-friendly exit codes (`--fail-on-open`).

## Usage

```powershell
# Scan all common ports on a public IP
python main.py 203.0.113.10

# Scan with custom log file and JSON report
python main.py 203.0.113.10 --log-file logs/audit.log --json-out report.json

# Scan specific ports or ranges and grab service banners
python main.py example.com --ports 22,80,443,8000-8085 --banner

# Fail with exit code 2 if any open ports are found
python main.py 203.0.113.10 --fail-on-open
```

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
