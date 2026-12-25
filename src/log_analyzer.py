import csv
from collections import defaultdict
from pathlib import Path
from datetime import datetime

# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# File paths
LOG_FILE = BASE_DIR / "data" / "security_logs.csv"
REPORT_DIR = BASE_DIR / "reports"
REPORT_FILE = REPORT_DIR / "security_alerts.csv"

# Create reports folder automatically
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Count failed login attempts
failed_attempts = defaultdict(int)

# Read security logs
with open(LOG_FILE, "r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        if row["status"].strip().lower() == "failed":
            ip = row["source_ip"].strip()
            failed_attempts[ip] += 1

# Store detected alerts
alerts = []

print("\n===== MINI SOC SECURITY LOG ANALYZER =====")

for ip, count in failed_attempts.items():

    # Determine severity
    if count >= 5:
        severity = "HIGH"
    elif count >= 3:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    alert = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": ip,
        "failed_attempts": count,
        "severity": severity,
        "detection": "Repeated Failed Login Attempts"
    }

    alerts.append(alert)

    print(f"\n[{severity} ALERT]")
    print("Source IP:", ip)
    print("Failed attempts:", count)

# Generate CSV report
fieldnames = [
    "timestamp",
    "source_ip",
    "failed_attempts",
    "severity",
    "detection"
]

with open(REPORT_FILE, "w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(alerts)

print("\n===== ANALYSIS COMPLETED =====")
print("Total suspicious IP addresses:", len(alerts))
print("Report saved to:", REPORT_FILE)
