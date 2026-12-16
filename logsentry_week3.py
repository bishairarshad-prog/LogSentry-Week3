
import re
import csv
import json
import argparse

from datetime import datetime
from collections import Counter, defaultdict
from pathlib import Path

# ==============================
# LOGSENTRY WEEK 3
# CONFIGURATION SETTINGS
# ==============================

FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

LOG_FILE = "sample_auth.log"
LINUX_LOG_FILE = "sample_linux_auth.log"

CSV_REPORT = "alerts.csv"
JSON_REPORT = "alerts.json"
TEXT_REPORT = "security_report.txt"

print("=" * 55)
print("       LOGSENTRY - ADVANCED LOG ANALYZER")
print("=" * 55)

# ==============================
# WEEK 2 LOG FORMAT PARSER
# ==============================

def parse_week2_log(line):

    pattern = (
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
        r"\d{2}:\d{2}:\d{2}) \| "
        r"username=(?P<user>\w+) \| "
        r"ip=(?P<ip>[\d.]+) \| "
        r"status=(?P<status>SUCCESS|FAILED)$"
    )

    match = re.match(pattern, line.strip())

    if not match:
        return None

    return match.groupdict()


# ==============================
# LINUX AUTH.LOG PARSER
# ==============================

def parse_linux_log(line):

    pattern = (
        r"^(?P<month>[A-Z][a-z]{2}) "
        r"(?P<day>\d{1,2}) "
        r"(?P<time>\d{2}:\d{2}:\d{2}) "
        r"(?P<host>\S+) sshd\[\d+\]: "
        r"(?P<event>Accepted|Failed) password for "
        r"(?:(?:invalid user) )?"
        r"(?P<user>\w+) from "
        r"(?P<ip>[\d.]+) port \d+ ssh2$"
    )

    match = re.match(pattern, line.strip())

    if not match:
        return None

    data = match.groupdict()

    data["timestamp"] = (
        f"{data['month']} {data['day']} {data['time']}"
    )

    data["status"] = (
        "SUCCESS" if data["event"] == "Accepted" else "FAILED"
    )

    return data

# ==============================
# FORMAT SELECTION
# ==============================

def select_parser(log_format):

    if log_format == "week2":
        return parse_week2_log

    elif log_format == "linux":
        return parse_linux_log

    else:
        raise ValueError("Unsupported log format selected.")

# ==============================
# SAFE LOG FILE READER
# ==============================

def read_log_file(file_path, parser):

    records = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:

            lines = file.readlines()

            if not lines:
                print("WARNING: Log file is empty.")
                return records

            for line_number, line in enumerate(lines, start=1):

                record = parser(line)

                if record is None:
                    print(
                        f"WARNING: Invalid log line at {line_number}"
                    )
                    continue

                records.append(record)

    except FileNotFoundError:
        print(f"ERROR: File not found: {file_path}")

    except PermissionError:
        print(f"ERROR: Permission denied: {file_path}")

    except UnicodeDecodeError:
        print(f"ERROR: Unable to decode file: {file_path}")

    except OSError as error:
        print(f"ERROR: Unable to read file: {error}")

    return records

# ==============================
# SECURITY ALERT DETECTION
# ==============================

def detect_alerts(records):

    alerts = []
    failed_attempts = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            key = (record["ip"], record["user"])
            failed_attempts[key].append(record)

    for (ip, user), attempts in failed_attempts.items():

        def get_time(record):
            timestamp = record["timestamp"]

            if "-" in timestamp:
                return datetime.strptime(
                    timestamp, "%Y-%m-%d %H:%M:%S"
                )

            return datetime.strptime(
    f"{timestamp} 2026",
    "%b %d %H:%M:%S %Y"
)

        attempts.sort(key=get_time)

        for i in range(len(attempts) - FAILURE_THRESHOLD + 1):

            window = attempts[i:i + FAILURE_THRESHOLD]

            first_time = get_time(window[0])
            last_time = get_time(window[-1])

            difference = (last_time - first_time).total_seconds() / 60

            if difference <= TIME_WINDOW_MINUTES:

                alerts.append({
                    "time": window[-1]["timestamp"],
                    "ip": ip,
                    "user": user,
                    "count": len(window),
                    "rule_name": "Brute Force Detection",
                    "severity": "HIGH"
                })

                break

    return alerts


# ==============================
# EXPORT ALERTS TO CSV
# ==============================

def export_csv(alerts):

    fieldnames = [
        "time",
        "ip",
        "user",
        "count",
        "rule_name",
        "severity"
    ]

    try:
        with open(CSV_REPORT, "w", newline="", encoding="utf-8") as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames
            )

            writer.writeheader()
            writer.writerows(alerts)

        print(f"CSV report saved: {CSV_REPORT}")

    except OSError as error:
        print(f"ERROR: CSV export failed: {error}")

# ==============================
# EXPORT ALERTS TO JSON
# ==============================

def export_json(alerts):

    try:
        with open(JSON_REPORT, "w", encoding="utf-8") as file:

            json.dump(
                alerts,
                file,
                indent=4
            )

        print(f"JSON report saved: {JSON_REPORT}")

    except OSError as error:
        print(f"ERROR: JSON export failed: {error}")

# ==============================
# GENERATE TEXT SECURITY REPORT
# ==============================

def generate_report(records, alerts):

    total_logins = len(records)
    successful = sum(1 for r in records if r["status"] == "SUCCESS")
    failed = sum(1 for r in records if r["status"] == "FAILED")

    report = [
        "=" * 50,
        "          LOGSENTRY SECURITY REPORT",
        "=" * 50,
        f"Total Login Records : {total_logins}",
        f"Successful Logins   : {successful}",
        f"Failed Logins       : {failed}",
        f"Security Alerts     : {len(alerts)}",
        "-" * 50,
        "DETECTED SECURITY ALERTS",
        "-" * 50
    ]

    if alerts:
        for alert in alerts:
            report.append(
                f"User: {alert['user']} | "
                f"IP: {alert['ip']} | "
                f"Attempts: {alert['count']} | "
                f"Severity: {alert['severity']}"
            )
    else:
        report.append("No suspicious activity detected.")

    report.append("=" * 50)

    try:
        with open(TEXT_REPORT, "w", encoding="utf-8") as file:
            file.write("\n".join(report))

        print(f"Security report saved: {TEXT_REPORT}")

    except OSError as error:
        print(f"ERROR: Report generation failed: {error}")

# ==============================
# TERMINAL SECURITY SUMMARY
# ==============================

def display_summary(records, alerts):

    successful = sum(
        1 for record in records
        if record["status"] == "SUCCESS"
    )

    failed = sum(
        1 for record in records
        if record["status"] == "FAILED"
    )

    print("\n" + "=" * 55)
    print("             LOGSENTRY SECURITY SUMMARY")
    print("=" * 55)

    print(f"{'Total Records':<30}: {len(records)}")
    print(f"{'Successful Logins':<30}: {successful}")
    print(f"{'Failed Logins':<30}: {failed}")
    print(f"{'Security Alerts':<30}: {len(alerts)}")

    print("-" * 55)
    print("DETECTED ALERTS")
    print("-" * 55)

   
    if alerts:
        print(
            f"{'USERNAME':<35}"
            f"{'IP ADDRESS':<20}"
            f"{'COUNT':<10}"
            f"{'SEVERITY'}"
        )

        for alert in alerts:
            print(
                f"{alert['user']:<35}"
                f"{alert['ip']:<20}"
                f"{alert['count']:<10}"
                f"{alert['severity']}"
            )
    else:
        print("No security alerts detected.")

    print("=" * 55)

# ==============================
# MAIN PROGRAM
# ==============================

def main():

    argument_parser = argparse.ArgumentParser(
        description="LogSentry Advanced Security Log Analyzer"
    )

    argument_parser.add_argument(
        "--format",
        choices=["week2", "linux"],
        required=True,
        help="Select log format"
    )

    argument_parser.add_argument(
        "--file",
        required=True,
        help="Path to authentication log file"
    )

    args = argument_parser.parse_args()

    parser = select_parser(args.format)

    print(f"\nSelected Format: {args.format}")
    print(f"Reading File: {args.file}")

    records = read_log_file(args.file, parser)

    if not records:
        print("\nNo valid log records found.")
        return

    alerts = detect_alerts(records)
    alerts.extend(detect_password_spraying(records))

    export_csv(alerts)
    export_json(alerts)

    generate_report(records, alerts)

    display_summary(records, alerts)

# ==============================
# PASSWORD SPRAYING DETECTION
# ==============================

PASSWORD_SPRAY_THRESHOLD = 5


def detect_password_spraying(records):

    alerts = []

    ip_users = defaultdict(set)
    ip_failures = defaultdict(int)

    for record in records:

        if record["status"] == "FAILED":

            ip = record["ip"]
            user = record["user"]

            ip_users[ip].add(user)
            ip_failures[ip] += 1

    for ip, users in ip_users.items():

        if len(users) >= PASSWORD_SPRAY_THRESHOLD:

            alerts.append({
                "time": records[-1]["timestamp"],
                "ip": ip,
                "user": ", ".join(sorted(users)),
                "count": ip_failures[ip],
                "rule_name": "Password Spraying Detection",
                "severity": "CRITICAL"
            })

    return alerts

if __name__ == "__main__":
    main()

