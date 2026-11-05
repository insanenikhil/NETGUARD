# NETGUARD
### Intelligent Network Threat Detection and Forensic Analysis System

NETGUARD is a Python-based university project designed to monitor network traffic, identify suspicious activity, assess security risks, and maintain tamper-evident forensic event logs.

It includes a web-based dashboard that allows users to interact with the monitoring system through a browser.

## Features

- Live network packet capture using Scapy.
- Packet parsing for IPv4, IPv6, TCP, UDP, ICMP, ARP and DNS.
- Network flow tracking.
- Rule-based detection of possible TCP SYN floods and port scans.
- Monitoring of selected service ports.
- Risk assessment with NORMAL, LOW, MEDIUM and HIGH levels.
- JSONL forensic event logging.
- SHA-256 hash-chain integrity verification.
- Flask web dashboard.
- Live monitoring start and stop controls.
- Network statistics, flow information and threat alerts.

## Project Architecture

| File | Purpose |
|---|---|
| `main.py` | Integrates the main security modules |
| `packet_capture.py` | Handles packet capture |
| `packet_parser.py` | Extracts packet information |
| `flow_analyzer.py` | Tracks network flows |
| `threat_detector.py` | Detects suspicious traffic patterns |
| `risk_scorer.py` | Calculates risk scores and levels |
| `forensic_logger.py` | Records events and verifies log integrity |
| `web_dashboard/app.py` | Flask dashboard backend |
| `web_dashboard/templates/index.html` | Dashboard interface |
| `web_dashboard/static/` | Dashboard CSS and JavaScript |
| `tests/` | Unit tests |

## Requirements

- Python 3
- Flask 3.1.3
- Scapy 2.8.0
- Linux environment with a supported network interface

## Installation

Clone the repository:

```bash
git clone <YOUR_PRIVATE_REPOSITORY_URL>
cd intelligent-network-security
Create and activate a virtual environment:

    python3 -m venv venv
    source venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

## Running NETGUARD

### Web Dashboard

    sudo venv/bin/python web_dashboard/app.py

Open in your browser:

    http://127.0.0.1:5000

Select your network interface, such as eth0, and click Start Monitoring.

### Command-Line Monitoring

    sudo venv/bin/python main.py -i eth0 -c 20

### Verify Forensic Logs

    python main.py --verify-logs

## Testing

Run the unit tests:

    python -m unittest discover -s tests -v

The project includes tests for packet parsing, flow tracking, risk scoring and threat detection.

## Forensic Logging

Security events are stored locally in JSONL format. Each event includes a SHA-256 hash linked to the previous event for integrity verification.

Log files are excluded from Git to avoid publishing captured network information.

## Limitations

- Detection uses predefined rules and thresholds, not machine learning.
- Alerts indicate potentially suspicious activity, not confirmed attacks.
- Packet capture requires appropriate system privileges.
- The dashboard currently runs locally and is not cloud-hosted.
- Hash-chain verification can detect changes to logged entries, but does not prevent someone from rewriting the entire log chain.

## Academic Purpose

NETGUARD is a university project demonstrating network packet analysis, threat detection, risk assessment and forensic log integrity.
