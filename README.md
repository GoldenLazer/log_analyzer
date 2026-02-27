# log_analyzer
Real-time Linux log monitoring tool that detects brute force attacks, privilege escalation, and suspicious system activity — built to protect my own machine.
# Log Analyzer 🔍

A real-time Linux log monitoring tool that watches system logs for suspicious
activity and fires instant alerts when potential threats are detected. Built
to protect against unauthorized access, privilege escalation, and malicious
activity on Linux systems.

## Motivation

A few months ago I noticed my laptop was running unusually slow and some of my
settings had changed in ways I didn't remember changing. I didn't know if
someone had accessed my machine, if something had been installed without my
knowledge, or if it was just a coincidence. I had no way to know what had
actually happened because I wasn't logging anything.

## What It Detects

### SSH Attacks
- Brute force login attempts (configurable threshold)
- Successful logins following failed attempts — possible successful brute force
- Invalid username login attempts
- Root login attempts
- Authentication abandoned mid-session

### Account & Authentication Activity
- New user accounts being created
- Users being added to the sudo group
- Failed and successful su to root
- PAM authentication failures
- Password changes

### Privilege Escalation
- Sensitive sudo commands (passwd, shadow file access, etc.)
- Repeated sudo authentication failures
- Unauthorized sudo attempts by non-sudoers users
- Sudo root sessions being opened

### System & Service Events
- Service crashes and segfaults
- Services failing to start
- Out of memory killer triggered
- Suspicious cron jobs (wget, curl, reverse shells)
- Firewall rule changes
- New USB devices connected
- System reboots

## How It Works

The tool tails `/var/log/auth.log` in real time using Python's file seeking.
Every new line that appears in the log is passed through four detector modules,
each specialized for a different threat category. If a line matches a known
suspicious pattern, an alert is immediately printed to the terminal and written
to a timestamped log file.
```
[2026-02-27 19:21:00] BRUTE FORCE DETECTED — 3 failed login attempts from 192.168.1.100 (user: root)
[2026-02-27 19:21:03] SUCCESSFUL LOGIN after 3 failed attempts — IP: 192.168.1.100 — possible successful brute force
[2026-02-27 19:21:07] SENSITIVE SUDO COMMAND — user: unknown ran: /bin/cat /etc/shadow
```

## Installation
```bash
git clone https://github.com/GoldenLazer/log_analyzer.git
cd log_analyzer
```

No external dependencies — uses Python 3 standard library only.

## Usage
```bash
# Watch default auth log
sudo python3 main.py

# Watch a specific log file
sudo python3 main.py --log /var/log/syslog

# Add yourself to adm group to run without sudo
sudo usermod -aG adm $USER
python3 main.py
```

## Testing

Simulate suspicious activity to verify the tool is working:
```bash
# Trigger brute force detection
ssh wronguser@localhost  # enter wrong password 3 times

# Trigger sudo alert
sudo cat /etc/shadow

# Trigger invalid user alert
ssh fakeuser@localhost
```

## Project Structure
```
log_analyzer/
├── main.py                 # entry point, watches logs in real time
├── config.json             # thresholds and settings
├── detectors/
│   ├── ssh.py              # brute force and SSH attack detection
│   ├── auth.py             # account and authentication monitoring
│   ├── sudo_check.py       # privilege escalation detection
│   └── services.py         # service and system event monitoring
└── logs/
    └── alerts.log          # timestamped record of all alerts
```

## Requirements

- Python 3.x
- Linux (Ubuntu/Debian)
- Read access to /var/log/auth.log
