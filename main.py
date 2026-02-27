import time
import os
import datetime
import argparse
from detectors import ssh, auth, sudo_check, services

LOG_FILE = "/var/log/auth.log"
ALERT_LOG = "logs/alerts.log"

def get_timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log_alert(message):
    """Write alert to both terminal and alerts.log"""
    timestamp = get_timestamp()
    alert = f"[{timestamp}] {message}"
    print(f"\n🚨 ALERT: {alert}")
    with open(ALERT_LOG, 'a') as f:
        f.write(alert + "\n")

def watch_log(log_file):
    """Watch a log file in real time and pass new lines to detectors"""
    print(f"\n[*] Log Analyzer Started")
    print(f"[*] Watching: {log_file}")
    print(f"[*] Time: {get_timestamp()}")
    print(f"[*] Alerts logged to: {ALERT_LOG}")
    print("\n[*] Monitoring... (Ctrl+C to stop)\n")
    print("="*60)

    # Open file and jump to end so we only see NEW lines
    with open(log_file, 'r') as f:
        f.seek(0, 2)  # seek to end of file

        while True:
            line = f.readline()

            if not line:
                time.sleep(0.1)  # no new line, wait briefly
                continue

            line = line.strip()

            # Pass each new line to every detector
            alert = None

            alert = ssh.detect(line)
            if alert:
                log_alert(alert)
                continue

            alert = auth.detect(line)
            if alert:
                log_alert(alert)
                continue

            alert = sudo.detect(line)
            if alert:
                log_alert(alert)
                continue

            alert = services.detect(line)
            if alert:
                log_alert(alert)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Real-time Linux log analyzer and threat detector",
        epilog="Example: sudo python3 main.py --log /var/log/auth.log"
    )

    parser.add_argument(
        '--log',
        default=LOG_FILE,
        help=f'Log file to monitor (default: {LOG_FILE})'
    )

    parser.add_argument(
        '--quiet',
        action='store_true',
        help='Only show alerts, suppress startup messages'
    )

    args = parser.parse_args()

    # Make sure alerts log directory exists
    os.makedirs("logs", exist_ok=True)

    try:
        watch_log(args.log)
    except FileNotFoundError:
        print(f"[!] Log file not found: {args.log}")
        print("[!] Try: sudo apt install openssh-server")
    except PermissionError:
        print(f"[!] Permission denied reading {args.log}")
        print("[!] Run with sudo: sudo python3 main.py")
    except KeyboardInterrupt:
        print("\n\n[*] Log analyzer stopped")
        print(f"[*] Alerts saved to: {ALERT_LOG}")