# Network Security Log Analyzer

A simple Python tool for analyzing network connection logs and detecting suspicious activity.

This project was created as a practice project for entry-level roles in:

- Information Security
- Security Analyst
- Presales Security Engineer

The tool parses network logs, builds statistics, and detects possible security issues.

---

## Features

The analyzer performs:

✔ IP connection statistics  
✔ Port usage statistics  
✔ Top active IP addresses  
✔ Top used ports  
✔ Detection of suspicious IPs  
✔ Detection of possible port scanning

---

## Log Format

The program expects logs in the following format:

IP_ADDRESS PORT

Example:

192.168.1.10 443  
192.168.1.15 80  
192.168.1.20 22

Each line represents a network connection.

---

## Suspicious Activity Detection

### 1. High connection activity

If an IP generates too many connections, it may indicate:

- brute-force attempts
- automated scripts
- bots

### 2. Port scanning

If one IP connects to many different ports, it may indicate:

- port scanning
- reconnaissance activity

---

## Requirements

- Python 3.7+
- No external dependencies required

## Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/network-log-analyzer.git
cd network-log-analyzer
```

2. That's it! The tool only uses Python standard library.

## Usage

Run the analyzer with:

```bash
python log_analyzer.py --file <path_to_log_file>
```

Example:

```bash
python log_analyzer.py --file sample_logs.txt
```

## Example Output

```
=== IP statistics ===
192.168.1.10 — 6 connections
192.168.1.15 — 3 connections
192.168.1.20 — 2 connections
10.0.0.1 — 8 connections

=== Top active IP ===
10.0.0.1 — 8
192.168.1.10 — 6
192.168.1.15 — 3
192.168.1.20 — 2

=== Top ports ===
443 — 4 connections
80 — 3 connections
22 — 3 connections
21 — 2 connections
25 — 2 connections

=== Suspicious activity ===
[ALERT] High connection volume from 10.0.0.1 (8)
[ALERT] Possible port scanning from 10.0.0.1 (8 ports)
[ALERT] High connection volume from 192.168.1.10 (6)
[ALERT] Possible port scanning from 192.168.1.10 (5 ports)
```

## Project Structure

```
network-log-analyzer/
├── log_analyzer.py      # Main analyzer script
├── sample_logs.txt      # Example log file
└── README.md            # This file
```

## How It Works

1. **Reads logs** – parses IP and port pairs from the log file
2. **Calculates statistics** – counts connections per IP and port usage
3. **Analyzes patterns** – identifies suspicious behavior
4. **Generates report** – displays findings in organized format

## Thresholds

- **Suspicious IP threshold**: 10+ connections (configurable in code)
- **Port scanning threshold**: 5+ different ports (configurable in code)

## License

MIT
