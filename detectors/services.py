# detectors/services.py
# Detects suspicious service activity and system events

import re

def detect(line):
    """
    Pass each log line here.
    Returns an alert string if suspicious, None if normal.
    """

    # Service crashed
    if "segfault" in line.lower():
        service = extract_service(line)
        return f"SERVICE CRASH (SEGFAULT) — {service}"

    # Service failed to start
    if "failed to start" in line.lower():
        service = extract_systemd_service(line)
        return f"SERVICE FAILED TO START — {service}"

    # Service stopped unexpectedly
    if "killed" in line.lower() and "signal" in line.lower():
        service = extract_service(line)
        return f"SERVICE KILLED BY SIGNAL — {service}"

    # Out of memory killer triggered
    if "out of memory" in line.lower() or "oom_kill" in line.lower():
        process = extract_oom_process(line)
        return f"OUT OF MEMORY KILLER TRIGGERED — killed process: {process}"

    # SSH service restarted
    if "sshd" in line and "restart" in line.lower():
        return "SSH SERVICE RESTARTED — verify this was intentional"

    # Cron job executed
    if "CRON" in line and "CMD" in line:
        user = extract_cron_user(line)
        command = extract_cron_command(line)
        # Only alert on suspicious cron commands
        suspicious_cron = [
            "wget", "curl", "nc ", "bash -i",
            "python -c", "chmod", "/tmp/"
        ]
        for suspicious in suspicious_cron:
            if suspicious in command:
                return (
                    f"SUSPICIOUS CRON JOB — user: {user} "
                    f"ran: {command}"
                )

    # System reboot
    if "reboot" in line.lower() and "system boot" in line.lower():
        return "SYSTEM REBOOT DETECTED"

    # Disk error
    if "I/O error" in line or "disk error" in line.lower():
        device = extract_device(line)
        return f"DISK I/O ERROR DETECTED — device: {device}"

    # Firewall rule changed
    if "ufw" in line.lower() and any(x in line for x in ["ALLOW", "DENY", "DELETE", "RESET"]):
        return f"FIREWALL RULE CHANGED — {line.strip()}"

    # New USB device connected
    if "usb" in line.lower() and "new" in line.lower():
        return f"NEW USB DEVICE CONNECTED — {line.strip()}"

    return None  # nothing suspicious


def extract_service(line):
    """Extract service name from a log line"""
    parts = line.split()
    for i, part in enumerate(parts):
        if "[" in part:
            return part.split("[")[0]
    return "unknown"


def extract_systemd_service(line):
    """Extract service name from systemd log line"""
    match = re.search(r"Failed to start (.+?)\.", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_oom_process(line):
    """Extract process name from OOM killer log line"""
    match = re.search(r"Kill process \d+ \((.+?)\)", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_cron_user(line):
    """Extract user from cron log line"""
    match = re.search(r"\((\w+)\) CMD", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_cron_command(line):
    """Extract command from cron log line"""
    match = re.search(r"CMD \((.+?)\)", line)
    if match:
        return match.group(1)
    return "unknown"


def extract_device(line):
    """Extract device name from disk error line"""
    match = re.search(r"(/dev/\w+)", line)
    if match:
        return match.group(1)
    return "unknown"


def run_all():
    return []