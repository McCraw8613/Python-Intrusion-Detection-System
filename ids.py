
"""
Python Intrusion Detection System (IDS)

Purpose:
Analyze authentication logs, detect suspicious login
activity, and generate automated security alerts
and CSV incident reports.

Security Automation Final Project
"""

import re
import csv
import argparse
import ipaddress

from datetime import datetime, timedelta
from collections import defaultdict, deque
from pathlib import Path


# Default detection settings
DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW = 5
DEFAULT_REPORT = "reports/alerts.csv"


# Patterns used to identify authentication events
FAILED_PATTERN = re.compile(
    r"Failed password .*?from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) .*?from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

TIMESTAMP_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2})"
)


def parse_log_line(line):
    """Extract timestamp, event type, and IP address."""

    timestamp_match = TIMESTAMP_PATTERN.search(line)

    if not timestamp_match:
        return None

    year = datetime.now().year

    try:
        timestamp = datetime.strptime(
            f"{year} {timestamp_match.group('month')} "
            f"{timestamp_match.group('day')} "
            f"{timestamp_match.group('time')}",
            "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return None

    # Identify failed or successful login attempts
    failed = FAILED_PATTERN.search(line)
    successful = SUCCESS_PATTERN.search(line)

    if failed:
        event_type = "FAILED"
        ip = failed.group("ip")

    elif successful:
        event_type = "SUCCESS"
        ip = successful.group("ip")

    else:
        return None

    # Validate the extracted IP address
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    return timestamp, event_type, ip


def generate_report(alerts, report_file):
    """Save detected security incidents to a CSV file."""

    report_path = Path(report_file)

    # Create the reports directory if it does not exist
    report_path.parent.mkdir(parents=True, exist_ok=True)

    # Create the CSV report and write its contents
    with open(
        report_path,
        "w",
        newline="",
        encoding="utf-8"
    ) as report:

        writer = csv.writer(report)

        # Write the column headings
        writer.writerow([
            "Timestamp",
            "IP Address",
            "Failed Attempts",
            "Alert"
        ])

        # Write each detected security incident
        writer.writerows(alerts)

    print(f"Security report saved to: {report_path}")


def detect_brute_force(
    log_file,
    threshold,
    window_minutes,
    report_file=DEFAULT_REPORT
):
    """Detect repeated failed login attempts by IP address."""

    failures = defaultdict(deque)
    alerted_ips = set()

    # Store detected incidents for CSV reporting
    alerts = []

    window = timedelta(minutes=window_minutes)

    total_events = 0
    failed_logins = 0
    successful_logins = 0
    alert_count = 0

    print("=== Python Intrusion Detection System ===")
    print(f"Analyzing: {log_file}")
    print(f"Detection threshold: {threshold} failed attempts")
    print(f"Detection window: {window_minutes} minutes")
    print("-" * 50)

    with open(log_file, "r", encoding="utf-8") as logfile:

        for line in logfile:

            event = parse_log_line(line)

            # Skip unrecognized or invalid log entries
            if event is None:
                continue

            timestamp, event_type, ip = event
            total_events += 1

            # Record successful authentication events
            if event_type == "SUCCESS":
                successful_logins += 1
                print(f"[INFO] Successful login from {ip}")
                continue

            # Record failed authentication events
            failed_logins += 1
            failures[ip].append(timestamp)

            # Remove attempts outside the detection window
            cutoff = timestamp - window

            while failures[ip] and failures[ip][0] < cutoff:
                failures[ip].popleft()

            attempt_count = len(failures[ip])

            print(
                f"[MONITOR] Failed login from {ip} "
                f"({attempt_count} attempts)"
            )

            # Generate an alert when the threshold is reached
            if attempt_count >= threshold and ip not in alerted_ips:

                alerted_ips.add(ip)
                alert_count += 1

                print("\n[SECURITY ALERT]")
                print(f"Possible brute-force attack: {ip}")
                print(f"Failed attempts: {attempt_count}")
                print(f"Timestamp: {timestamp}")
                print("-" * 50)

                # Store the incident for the CSV report
                alerts.append([
                    timestamp,
                    ip,
                    attempt_count,
                    "Possible brute-force attack"
                ])

    # Display the final scan results
    print("\n=== IDS Scan Summary ===")
    print(f"Total authentication events: {total_events}")
    print(f"Failed login attempts: {failed_logins}")
    print(f"Successful logins: {successful_logins}")
    print(f"Total security alerts: {alert_count}")

    # Automatically generate the security report
    generate_report(alerts, report_file)

    print("IDS scan completed successfully.")



if __name__ == "__main__":

    # Configure command-line arguments
    parser = argparse.ArgumentParser(
        description="Python Intrusion Detection System"
    )

    parser.add_argument(
        "--log-file",
        default="sample_auth.log",
        help="Path to the authentication log file"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help="Number of failed attempts required for an alert"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=DEFAULT_WINDOW,
        help="Detection window in minutes"
    )

    parser.add_argument(
        "--report",
        default=DEFAULT_REPORT,
        help="Path to the CSV incident report"
    )

    # Read the user's command-line arguments
    args = parser.parse_args()

    # Validate detection settings
    if args.threshold < 1:
        parser.error("Threshold must be a positive integer.")

    if args.window < 1:
        parser.error("Detection window must be a positive integer.")

    # Verify that the authentication log exists
    if not Path(args.log_file).is_file():
        parser.error(f"Log file not found: {args.log_file}")

    # Prevent accidentally overwriting the input log
    if Path(args.log_file).resolve() == Path(args.report).resolve():
        parser.error("The report cannot overwrite the input log.")

    # Run the IDS using the selected settings
    detect_brute_force(
        args.log_file,
        args.threshold,
        args.window,
        args.report
    )
