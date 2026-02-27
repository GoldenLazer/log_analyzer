# detectors/ssh.py
# Detects SSH-related suspicious activity

# Track failed attempts per IP for brute force detection
failed_attempts = {}
BRUTE_FORCE_THRESHOLD = 3  # alert after this many failed attempts


def detect(line):
    """
    Pass each log line here.
    Returns an alert string if suspicious, None if normal.
    """

    # Failed password attempt
    if "Failed password" in line:
        ip = extract_ip(line)
        user = extract_user(line)

        if ip:
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1
            count = failed_attempts[ip]

            if count == BRUTE_FORCE_THRESHOLD:
                return (
                    f"BRUTE FORCE DETECTED — {count} failed login attempts "
                    f"from {ip} (user: {user})"
                )
            elif count > BRUTE_FORCE_THRESHOLD:
                return (
                    f"ONGOING BRUTE FORCE — {count} failed attempts "
                    f"from {ip} (user: {user})"
                )
            else:
                return f"Failed SSH login attempt from {ip} (user: {user}) — {count} attempt(s)"

    # Successful login after failures — could indicate successful brute force
    if "Accepted password" in line or "Accepted publickey" in line:
        ip = extract_ip(line)
        user = extract_user(line)

        if ip and ip in failed_attempts and failed_attempts[ip] > 0:
            prior = failed_attempts[ip]
            failed_attempts[ip] = 0  # reset counter
            return (
                f"SUCCESSFUL LOGIN after {prior} failed attempts — "
                f"IP: {ip} (user: {user}) — possible successful brute force"
            )

    # Invalid user attempt
    if "Invalid user" in line:
        ip = extract_ip(line)
        user = extract_user(line)
        return f"Login attempt with invalid username '{user}' from {ip}"

    # Root login attempt
    if "ROOT LOGIN" in line or ("Failed password for root" in line):
        ip = extract_ip(line)
        return f"ROOT LOGIN ATTEMPT detected from {ip}"

    # Connection closed without authentication
    if "Connection closed by authenticating user" in line:
        ip = extract_ip(line)
        user = extract_user(line)
        return f"Authentication abandoned by {ip} (user: {user})"

    return None  # nothing suspicious


def extract_ip(line):
    """Extract IP address from a log line"""
    parts = line.split()
    for i, part in enumerate(parts):
        if part in ("from", "port") and i > 0:
            if part == "from":
                candidate = parts[i + 1] if i + 1 < len(parts) else None
                if candidate and is_valid_ip(candidate):
                    return candidate
    return "unknown"


def extract_user(line):
    """Extract username from a log line"""
    parts = line.split()
    for i, part in enumerate(parts):
        if part in ("user", "for") and i + 1 < len(parts):
            return parts[i + 1]
    return "unknown"


def is_valid_ip(s):
    """Basic IP address validation"""
    parts = s.split(".")
    if len(parts) == 4:
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False
    return False