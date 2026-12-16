# 🛡️ LogSentry – Advanced Log Analyzer

**A Python-Based Security Log Monitoring & Threat Detection Tool**

LogSentry is a cybersecurity project designed to analyze authentication logs, identify suspicious login activities, and generate security alerts. It supports multiple log formats and produces clear reports to help understand potential security threats.

## 🚀 Key Features

- **Multiple Log Formats:** Supports Week 2 authentication logs and Linux `auth.log` format.
- **Log Analysis:** Extracts timestamps, usernames, IP addresses, and login statuses.
- **Brute-Force Detection:** Identifies repeated failed login attempts within a defined time window.
- **Password Spraying Detection:** Detects multiple usernames targeted from the same IP address.
- **Security Alerts:** Classifies detected threats by severity.
- **Report Generation:** Automatically exports security alerts in CSV, JSON, and TXT formats.
- **Error Handling:** Safely handles missing files, empty files, and invalid log records.
- **Command-Line Interface:** Allows users to select the log format and input file.

## 🛠️ Technologies Used

- Python 3
- Regular Expressions (Regex)
- CSV and JSON
- Argparse
- DateTime
- Collections

## 📂 Project Structure

```text
week 03/
│
├── logsentry_week3.py
├── sample_linux_auth.log
├── sample_week2_auth.log
├── sample_spraying.log
├── alerts.csv
├── alerts.json
├── security_report.txt
└── README.md
```

## ⚙️ How to Run

**1. Open the project folder in VS Code.**

**2. Run the analyzer using the Week 2 log format:**

```bash
python logsentry_week3.py --format week2 --file sample_week2_auth.log
```

**3. Run it using Linux authentication logs:**

```bash
python logsentry_week3.py --format linux --file sample_linux_auth.log
```

**4. Test Password Spraying Detection:**

```bash
python logsentry_week3.py --format week2 --file sample_spraying.log
```

## 📊 Generated Security Reports

LogSentry automatically creates three reports:

| Report | Purpose |
|---|---|
| `alerts.csv` | Structured security alerts for spreadsheet analysis |
| `alerts.json` | Machine-readable security alert data |
| `security_report.txt` | Human-readable security summary |

Each alert includes the timestamp, IP address, targeted username(s), attempt count, detection rule, and severity.

## 🔍 Sample Detection Results

| Detection Type | Result |
|---|---|
| Brute Force | Detected |
| Password Spraying | Detected |
| Alert Severity | HIGH / CRITICAL |

The analyzer also displays total records, successful logins, failed logins, and detected security alerts in the terminal.

## 🧪 Testing & Validation

The project was tested with:

- Week 2 authentication log format.
- Linux authentication log format.
- Brute-force login attempts.
- Password-spraying activity.
- Missing input files.
- Empty input files.
- CSV, JSON, and TXT report generation.

## 🎯 Project Objective

The goal of LogSentry is to demonstrate practical Python programming and cybersecurity concepts through authentication log analysis, suspicious activity detection, and automated security reporting.

## ⚠️ Disclaimer

This project uses sample authentication logs for educational and testing purposes. Only