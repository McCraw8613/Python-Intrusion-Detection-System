# Python Intrusion Detection System (IDS)

## Project Overview

This project is a Python-based Intrusion Detection System
developed for a Security Automation course. The program
analyzes simulated SSH authentication logs to identify
suspicious login activity and potential brute-force attacks.

The IDS automatically processes authentication events,
tracks failed login attempts by source IP address, generates
security alerts, and saves detected incidents to a CSV report.

## Project Objectives

- Automate authentication log analysis.
- Identify failed and successful login attempts.
- Detect potential brute-force attacks.
- Generate automated security alerts.
- Create CSV security incident reports.
- Implement configurable detection settings.
- Verify functionality through automated testing.

## Features

- Automated authentication log parsing
- IPv4 address validation
- Rule-based brute-force detection
- Configurable failed login threshold
- Configurable detection time window
- Duplicate alert prevention
- Automated CSV incident reporting
- Command-line input validation
- Eleven automated tests

## Development Environment

- Operating System: Windows 11
- Programming Language: Python 3.12.16
- IDE: PyCharm
- Environment Management: Miniconda
- Conda Environment: security-automation
- Version Control: Git and GitHub
- AI Assistance: ChatGPT and GitHub Copilot

## Dependencies

The project uses Python standard library modules:

- re
- csv
- argparse
- ipaddress
- datetime
- collections
- pathlib
- unittest
- tempfile
- subprocess
- sys
- contextlib
- io

No third-party Python packages are required.

## Project Structure

    Python-Intrusion-Detection-System/
    |-- ids.py
    |-- sample_auth.log
    |-- environment_test.py
    |-- README.md
    |-- LICENSE
    |-- .gitignore
    |-- reports/
    |   |-- alerts.csv
    |   |-- threshold_test.csv
    |-- tests/
    |   |-- test_ids.py
    |-- screenshots/
        |-- Project development and testing evidence

## Installation

Clone the GitHub repository:

```bash
git clone https://github.com/McCraw8613/Python-Intrusion-Detection-System.git
```

Navigate to the project directory:

```bash
cd Python-Intrusion-Detection-System
```

Verify that Python is installed:

```bash
python --version
```

## Running the IDS

Run the program with its default configuration:

```bash
python ids.py
```

The default detection settings are:

- Failed login threshold: 5 attempts
- Detection window: 5 minutes
- Input file: sample_auth.log
- Output report: reports/alerts.csv

## Command-Line Options

Display available command-line options:

```bash
python ids.py --help
```

| Argument | Description |
|---|---|
| --log-file | Authentication log file location |
| --threshold | Failed attempts required for an alert |
| --window | Detection window in minutes |
| --report | CSV incident report location |
| --help | Display available options |

Example using custom detection settings:

```bash
python ids.py --threshold 3 --window 5 --report reports/threshold_test.csv
```

## Detection Methodology

The IDS reads authentication log entries and extracts
timestamps, authentication results, and source IP addresses.

Failed login attempts are tracked independently for each
IP address. Attempts outside the configured detection
window are removed from the active count.

When an IP address reaches the configured failed login
threshold, the program generates a security alert and
records the incident in a CSV report.

The program generates a maximum of one alert per IP
address during each scan.

## Sample Execution Results

The default configuration produced the following results:

| Measurement | Result |
|---|---:|
| Total authentication events | 8 |
| Failed login attempts | 6 |
| Successful logins | 2 |
| Security alerts | 1 |
| Suspicious IP address | 192.0.2.10 |
| Failed attempts triggering alert | 5 |

The detected activity represents a simulated potential
brute-force attack.

## CSV Incident Reporting

The IDS automatically generates a CSV report containing:

- Timestamp
- IP address
- Failed attempts
- Alert description

The default report location is:

    reports/alerts.csv

Reports are replaced when the same output filename is
used during subsequent scans.

## Automated Testing

Run the automated tests using:

```bash
python -m unittest discover -s tests -v
```

The following scenarios were tested:

1. Brute-force detection
2. Command-line input validation
3. CSV report generation
4. Detection time window
5. Duplicate alert prevention
6. Failed login parsing
7. Invalid IP address rejection
8. Invalid log entry rejection
9. Normal login activity
10. Separate IP address tracking
11. Successful login parsing

### Test Results

- Total tests: 11
- Passed: 11
- Failed: 0
- Errors: 0
- Pass rate: 100%
- Recorded execution time: 0.109 seconds

## Program Demonstration

### Final IDS Execution

![Final IDS Execution](screenshots/09_IDS_Final_Program_Execution.png)

### CSV Incident Report

![CSV Incident Report](screenshots/05_IDS_CSV_Incident_Report.png)

### Automated Test Results

![Automated Test Results](screenshots/07_IDS_Automated_Unit_Test_Results.png)

## Use of AI Tools

ChatGPT assisted with project planning, Python code
development, troubleshooting, testing, and documentation.

GitHub Copilot was used to explain the brute-force
detection function, including how failed authentication
attempts are tracked by IP address and evaluated within
the configured detection window.

The program was executed and tested locally using PyCharm.

## Security Considerations

- All authentication events used for testing are simulated.
- Sample IP addresses are reserved for documentation.
- No actual brute-force attacks were conducted.
- No API keys or credentials are required.
- Input validation helps reject invalid detection settings.
- The program checks that the report path does not resolve
  to the input log path.

## Project Limitations

- The IDS analyzes static authentication logs.
- It does not monitor live Windows security events.
- The parser supports IPv4 authentication entries.
- Log timestamps are assumed to belong to the current year.
- Log entries are expected to be chronologically ordered.
- Only one alert per IP address is generated during a scan.
- Threshold-based detection may produce false positives.
- The program detects suspicious activity but does not
  automatically block IP addresses.

## Future Enhancements

- Real-time log monitoring
- Windows Event Log integration
- IPv6 address support
- Email notifications
- Historical incident report retention
- Additional intrusion detection rules
- Graphical security monitoring dashboard

## Educational Purpose

This project was developed for educational purposes to
demonstrate the application of Python programming and
security automation concepts.

## License

See the LICENSE file for licensing information.
