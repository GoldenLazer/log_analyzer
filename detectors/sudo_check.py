# detectors/sudo.py
# Detects suspicious sudo usage and privilege escalation

import re

# Track sudo failures per user for escalation detection
sudo_failures = {}
SUDO_FAILURE_THRESHOLD = 3

def detect(line):
    """
    Pass each log line here.
    Returns an alert string if suspicious, None if normal.
    """

    # Sudo command executed — log all sudo usage
    if "sudo:" in line and "COMMAND" in line:
        user = extract_sudo_user(line)
        command = extract_sudo_command(line)

        # Flag sensitive commands specifically
        sensitive_commands = [
            "passwd", "useradd", "userdel", "usermod",
            "chmod 777", "chown", "/etc/shadow", "/etc/passwd",
            "nc ", "netcat", "python -c", "bash -i",
            "rm -rf", "dd if", "/dev/sda"
        ]

        for sensitive in sensitive_commands:
            if sensitive in command:
                return (
                    f"SENSITIVE SUDO COMMAND — user: {user} "
                    f"ran: {command}"
                )

        # Log all other sudo usage as informational alert
        return f"SUDO COMMAND EXECUTED — user: {user} ran: {command}"

    # Sudo authentication failure
    if "sudo:" in line and "authentication failure" in line.lower():
        user = extract_sudo_user(line)

        sudo_failures[user] = sudo_failures.get(user, 0) + 1
        count = sudo_failures[user]

        if count >= SUDO_FAILURE_THRESHOLD:
            return (
                f"REPEATED SUDO FAILURES — user: {user} "
                f"failed {count} times — possible privilege escalation attempt"
            )
        return f"SUDO AUTHENTICATION FAILURE — user: {user} ({count} failure(s))"

    # Sudo session opened
    if "sudo:" in line and "session opened for user root" in line.lower():
        user = extract_by_user(line)
        return f"SUDO ROOT SESSION OPENED — by user: {user}"

    # Sudo session closed
    if "sudo:" in line and "session closed for user root" in line.lower():
        user = extract_by_user(line)
        # reset failure counter on successful session
        if user in sudo_failures:
            sudo_failures[user] = 0
        return None  # closing a session is normal, no alert needed

    # Incorrect sudo password
    if "sudo:" in line and "incorrect password" in line.lower():
        user = extract_sudo_user(line)
        return f"INCORRECT SUDO PASSWORD — user: {user}"

    # User not in sudoers
    if "sudo:" in line and "NOT in sudoers" in line:
        user = extract_sudo_user(line)
        return f"UNAUTHORIZED SUDO ATTEMPT — user: {user} is not in sudoers"

    return None  # nothing suspicious


def extract_sudo_user(line):
    """Extract the user who ran sudo"""
    match = re.search(r"sudo:\s+(\w+)", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_sudo_command(line):
    """Extract the command that was run with sudo"""
    match = re.search(r"COMMAND=(.*?)$", line)
    if match:
        return match.group(1).strip()
    return "unknown"


def extract_by_user(line):
    """Extract user from session opened/closed line"""
    match = re.search(r"by (\w+)", line)
    if match:
        return match.group(1)
    return "unknown"