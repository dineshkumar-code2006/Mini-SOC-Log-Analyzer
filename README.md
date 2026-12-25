\# Mini SOC – Security Log Analyzer



\## Project Overview

A Python-based Security Operations Center (SOC) log analysis tool that analyzes simulated Windows authentication event logs and identifies repeated failed login attempts.



\## Objectives

\- Analyze security event logs.

\- Identify failed login attempts.

\- Detect suspicious source IP addresses.

\- Classify alerts by severity.

\- Generate automated CSV security reports.



\## Technologies Used

\- Python 3.13.7

\- CSV

\- Python Collections

\- Windows CMD



\## Detection Rules



| Failed Attempts | Severity |

|---|---|

| 1–2 | LOW |

| 3–4 | MEDIUM |

| 5 or more | HIGH |



\## Project Structure

\- data/: Sample security logs.

\- src/: Python detection program.

\- reports/: Generated security reports.



\## How to Run



```bash

python src/log\_analyzer.py

```



\## Sample Detection Results



| Source IP | Failed Attempts | Severity |

|---|---:|---|

| 192.168.1.20 | 5 | HIGH |

| 192.168.1.30 | 1 | LOW |

| 192.168.1.40 | 3 | MEDIUM |

| 192.168.1.50 | 2 | LOW |



\## Limitations

\- Uses simulated security log data.

\- Counts failures across the complete dataset rather than a time window.

\- Does not connect to a live SIEM platform.

\- Detection thresholds are demonstration rules.



\## Future Improvements

\- Time-window-based detection.

\- Windows Event Log integration.

\- Interactive security dashboard.

\- MITRE ATT\&CK technique mapping.



\## Disclaimer

This project is intended for educational and defensive cybersecurity purposes.

