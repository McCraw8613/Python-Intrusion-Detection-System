
"""
Automated tests for the Python Intrusion Detection System.

Tests authentication log parsing, brute-force detection,
detection time windows, CSV reporting, and input validation.
"""

import unittest
import tempfile
import csv
import subprocess
import sys

from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO

from ids import parse_log_line, detect_brute_force


class TestIDS(unittest.TestCase):
    """Verify the functionality of the IDS."""

    def run_detection(self, lines, threshold=5, window=5):
        """Run the IDS using temporary test files."""

        with tempfile.TemporaryDirectory() as directory:

            log_file = Path(directory) / "test_auth.log"
            report_file = Path(directory) / "test_alerts.csv"

            log_file.write_text(
                "\n".join(lines) + "\n",
                encoding="utf-8"
            )

            # Suppress normal terminal output during testing
            with redirect_stdout(StringIO()):
                detect_brute_force(
                    str(log_file),
                    threshold,
                    window,
                    str(report_file)
                )

            # Read the generated incident report
            with report_file.open(
                "r", encoding="utf-8", newline=""
            ) as report:
                return list(csv.DictReader(report))

    def failed_event(self, time, ip="192.0.2.10"):
        """Create a simulated failed authentication event."""

        return (
            f"Dec 7 {time} server sshd[1001]: "
            f"Failed password for root from {ip} "
            "port 2222 ssh2"
        )

    def test_failed_login_parsing(self):
        """Test recognition of failed login attempts."""

        event = parse_log_line(
            self.failed_event("14:00:01")
        )

        self.assertIsNotNone(event)
        self.assertEqual(event[1], "FAILED")
        self.assertEqual(event[2], "192.0.2.10")

    def test_successful_login_parsing(self):
        """Test recognition of successful logins."""

        line = (
            "Dec 7 14:02:00 server sshd[1006]: "
            "Accepted password for student from "
            "192.0.2.20 port 2222 ssh2"
        )

        event = parse_log_line(line)

        self.assertIsNotNone(event)
        self.assertEqual(event[1], "SUCCESS")
        self.assertEqual(event[2], "192.0.2.20")

    def test_invalid_log_entry(self):
        """Verify that unrecognized entries are ignored."""

        self.assertIsNone(
            parse_log_line("Invalid authentication log")
        )

    def test_invalid_ip_address(self):
        """Verify that invalid IP addresses are rejected."""

        line = self.failed_event(
            "14:00:01", "999.999.999.999"
        )

        self.assertIsNone(parse_log_line(line))

    def test_brute_force_detection(self):
        """Verify that five failed attempts trigger an alert."""

        lines = [
            self.failed_event(f"14:00:0{i}")
            for i in range(1, 6)
        ]

        alerts = self.run_detection(lines)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["IP Address"], "192.0.2.10"
        )

    def test_normal_login_activity(self):
        """Verify that activity below the threshold is ignored."""

        lines = [
            self.failed_event("14:00:01"),
            self.failed_event("14:00:15")
        ]

        alerts = self.run_detection(lines)

        self.assertEqual(len(alerts), 0)

    def test_detection_time_window(self):
        """Verify that expired attempts do not trigger alerts."""

        lines = [
            self.failed_event("14:00:00"),
            self.failed_event("14:06:00"),
            self.failed_event("14:12:00"),
            self.failed_event("14:18:00"),
            self.failed_event("14:24:00")
        ]

        alerts = self.run_detection(lines)

        self.assertEqual(len(alerts), 0)

    def test_separate_ip_addresses(self):
        """Verify that IP addresses are tracked independently."""

        lines = [
            self.failed_event("14:00:01", "192.0.2.10"),
            self.failed_event("14:00:02", "192.0.2.20"),
            self.failed_event("14:00:03", "192.0.2.10"),
            self.failed_event("14:00:04", "192.0.2.20"),
            self.failed_event("14:00:05", "192.0.2.10")
        ]

        alerts = self.run_detection(lines)

        self.assertEqual(len(alerts), 0)

    def test_duplicate_alert_prevention(self):
        """Verify that duplicate alerts are prevented."""

        lines = [
            self.failed_event(f"14:00:{i:02d}")
            for i in range(1, 11)
        ]

        alerts = self.run_detection(lines)

        self.assertEqual(len(alerts), 1)

    def test_csv_report_generation(self):
        """Verify that incident report information is correct."""

        lines = [
            self.failed_event(f"14:00:0{i}")
            for i in range(1, 6)
        ]

        alerts = self.run_detection(lines)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["IP Address"], "192.0.2.10"
        )
        self.assertEqual(
            alerts[0]["Failed Attempts"], "5"
        )
        self.assertEqual(
            alerts[0]["Alert"],
            "Possible brute-force attack"
        )

    def test_command_line_validation(self):
        """Verify that invalid detection settings are rejected."""

        script = Path(__file__).resolve().parents[1] / "ids.py"

        result = subprocess.run(
            [
                sys.executable,
                str(script),
                "--threshold",
                "0"
            ],
            capture_output=True,
            text=True
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "Threshold must be a positive integer.",
            result.stderr
        )


if __name__ == "__main__":
    unittest.main()
