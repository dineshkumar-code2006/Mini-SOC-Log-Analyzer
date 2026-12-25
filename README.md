# Mini SOC – Security Log Analyzer

## Project Overview
A Python-based Security Operations Center (SOC) log analysis tool that analyzes simulated Windows authentication logs and detects repeated failed login attempts from suspicious source IP addresses.

## Objectives
- Analyze simulated security event logs.
- Identify failed login attempts.
- Detect repeated failures within a 5-minute time window.
- Generate HIGH severity security alerts.
- Export automated CSV security reports.

## Technologies Used
- Python 3.13.7
- CSV module
- Collections module
- Datetime module
- pathlib
- Windows CMD

## Detection Logic

| Condition | Result |
|---|---|
| 5 or more failed attempts within 5 minutes | HIGH alert |
| Fewer than 5 attempts within 5 minutes | No HIGH alert |

The detection threshold and time window are configurable in the Python program.

## Project Structure
- `data/` – Simulated security logs.
- `src/` – Python log analysis program.
- `reports/` – Generated security alert reports.

## How to Run

```bash
python src/log_analyzer.py
```

## Sample Detection Results

| Source IP | Failed Attempts Within 5 Minutes | Result |
|---|---:|---|
| 192.168.1.20 | 5 | HIGH |
| 192.168.1.60 | 3 in one window, 2 in another | No HIGH alert |

## Features
- CSV-based security log analysis.
- IP-based failed login aggregation.
- Five-minute time-window detection.
- HIGH severity alert generation.
- Invalid timestamp handling.
- Automated CSV report generation.

## Limitations
- Uses simulated security log data.
- Does not monitor live Windows authentication events.
- Does not connect to a SIEM platform.
- Detection thresholds are demonstration rules.

## Future Improvements
- Windows Event Log integration.
- Interactive security dashboard.
- MITRE ATT&CK technique mapping.
- Additional authentication anomaly detection.

## Disclaimer
This project is intended for educational and defensive cybersecurity purposes.

