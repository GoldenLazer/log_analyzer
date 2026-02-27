# detectors/auth.py
# Detects suspicious authentication and user account activity

import re

def detect(line):
    """
    Pass each log line here.
    Returns an alert string if suspicious, None if normal.
    """

    # New user account created
    if "new user" in line.lower() or "useradd" in line.lower():
        user = extract_new_user(line)
        return f"NEW USER ACCOUNT CREATED — username: {user}"

    # User added to sudo group
    if "sudo" in line and ("usermod" in line or "adduser" in line or "groupadd" in line):
        return f"USER ADDED TO SUDO GROUP — {line.strip()}"

    # User deleted
    if "userdel" in line or "deleted user" in line.lower():
        user = extract_deleted_user(line)
        return f"USER ACCOUNT DELETED — username: {user}"

    # Password changed
    if "password changed" in line.lower() or "chpasswd" in line.lower():
        user = extract_user(line)
        return f"PASSWORD CHANGED for user: {user}"

    # Authentication failure (non SSH)
    if "authentication failure" in line.lower() and "sshd" not in line:
        user = extract_user(line)
        return f"AUTHENTICATION FAILURE (non-SSH) — user: {user}"

    # Su attempt to root
    if "su" in line and "root" in line:
        if "FAILED" in line or "failed" in line:
            user = extract_user(line)
            return f"FAILED SU TO ROOT — user: {user}"
        elif "session opened" in line.lower():
            user = extract_user(line)
            return f"SU TO ROOT SUCCESSFUL — user: {user}"

    # PAM unix authentication failure
    if "pam_unix" in line and "authentication failure" in line:
        user = extract_pam_user(line)
        service = extract_pam_service(line)
        return f"PAM AUTHENTICATION FAILURE — service: {service} user: {user}"

    # Session opened for root
    if "session opened for user root" in line.lower():
        by_user = extract_by_user(line)
        return f"ROOT SESSION OPENED — by user: {by_user}"

    return None  # nothing suspicious


def extract_new_user(line):
    """Extract new username from useradd log line"""
    match = re.search(r"name=(\w+)", line)
    if match:
        return match.group(1)
    parts = line.split()
    for i, part in enumerate(parts):
        if part == "user" and i + 1 < len(parts):
            return parts[i + 1]
    return "unknown"


def extract_deleted_user(line):
    """Extract deleted username from userdel log line"""
    match = re.search(r"user '(\w+)'", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_user(line):
    """Extract username from a log line"""
    match = re.search(r"user[=: ]+(\w+)", line, re.IGNORECASE)
    if match:
        return match.group(1)
    return "unknown"


def extract_pam_user(line):
    """Extract username from PAM log line"""
    match = re.search(r"user=(\w+)", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_pam_service(line):
    """Extract service name from PAM log line"""
    match = re.search(r"pam_unix\((\w+)", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_by_user(line):
    """Extract the user who opened a root session"""
    match = re.search(r"by (\w+)", line)
    if match:
        return match.group(1)
    return "unknown"