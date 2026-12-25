
import csv
from collections import defaultdict
from pathlib import Path
from datetime import datetime, timedelta

# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# File paths
LOG_FILE = BASE_DIR / "data" / "security_logs.csv"
REPORT_DIR = BASE_DIR / "reports"
REPORT_FILE = REPORT_DIR / "security_alerts.csv"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Detection settings
TIME_WINDOW = timedelta(minutes=5)
THRESHOLD = 5

# Store failed login timestamps by IP
failed_events = defaultdict(list)

# Read security logs
with open(LOG_FILE, "r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        if row["status"].strip().lower() == "failed":
            ip = row["source_ip"].strip()

            try:
                event_time = datetime.strptime(
                    row["timestamp"].strip(),
                    "%Y-%m-%d %H:%M:%S"
                )
                failed_events[ip].append(event_time)

            except ValueError:
                print("Skipping invalid timestamp:", row["timestamp"])

# Store detected alerts
alerts = []

print("\n===== MINI SOC SECURITY LOG ANALYZER =====")

for ip, timestamps in failed_events.items():

    # Sort events by timestamp
    timestamps.sort()

    left = 0
    max_attempts = 0
    window_start = None
    window_end = None

    # Find maximum failures within 5 minutes
    for right in range(len(timestamps)):

        while timestamps[right] - timestamps[left] > TIME_WINDOW:
            left += 1

        current_count = right - left + 1

        if current_count > max_attempts:
            max_attempts = current_count
            window_start = timestamps[left]
            window_end = timestamps[right]

    # Generate alert if threshold is reached
    if max_attempts >= THRESHOLD:

        alert = {
            "source_ip": ip,
            "failed_attempts_in_5min": max_attempts,
            "window_start": window_start,
            "window_end": window_end,
            "severity": "HIGH",
            "detection": "Repeated Failed Logins Within 5 Minutes"
        }

        alerts.append(alert)

        print("\n[HIGH ALERT]")
        print("Source IP:", ip)
        print("Failed attempts within 5 minutes:", max_attempts)

# Generate CSV report
fieldnames = [
    "source_ip",
    "failed_attempts_in_5min",
    "window_start",
    "window_end",
    "severity",
    "detection"
]

with open(REPORT_FILE, "w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(alerts)

print("\n===== ANALYSIS COMPLETED =====")
print("Total high alerts:", len(alerts))
print("Report saved to:", REPORT_FILE)
