# Lightweight Network Vulnerability Scanner
**FYP – Mohammed Amaan Chowdhury (001318076)**  
University of Greenwich | BSc Computer Science (Cyber Security)  
Supervisor: Georgia Sakellari

---

## Overview

A passive, lightweight network vulnerability scanner built in Python,
aligned to the **UK Cyber Essentials** framework.  
No exploitation is attempted at any stage.

---

## Installation

```bash
# 1. Install system Nmap
sudo apt install nmap          # Debian / Ubuntu
brew install nmap              # macOS

# 2. Install Python dependencies
pip install -r requirements.txt
```

---

## Usage

```bash
# Phase 1 only – host discovery
sudo python main.py --target 192.168.1.0/24

# Phase 1 + 2 – quick port scan (top 100 ports)
sudo python main.py --target 192.168.1.0/24 --scan quick

# Full pipeline + PDF report
sudo python main.py --target 192.168.1.0/24 --scan quick \
    --pdf --org "Acme Ltd" --output-dir ./reports

# Full scan, 20 threads, JSON + PDF
sudo python main.py --target 192.168.1.0/24 --scan full \
    --workers 20 --pdf --json --output-dir ./reports

# Quiet mode (no terminal output, still writes reports)
sudo python main.py --target 192.168.1.0/24 --scan quick --pdf --quiet
```

### All CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--target` / `-t` | *(required)* | IP, CIDR, or hostname |
| `--mode` / `-m` | `auto` | Discovery: `auto`, `icmp`, `arp` |
| `--scan` / `-s` | *(off)* | Port scan: `quick` or `full` |
| `--workers` / `-w` | `10` | Parallel scan threads |
| `--timeout` | `120` | Per-host timeout (seconds) |
| `--no-flag` | off | Skip Phase 3 flagging |
| `--pdf` | off | Generate PDF report |
| `--json` | off | Generate JSON report |
| `--output-dir` / `-d` | `output_reports/` | Report output directory |
| `--org` | Unknown Organisation | Organisation name in PDF |
| `--scanned-by` | Network Scanner FYP | Operator name in PDF |
| `--quiet` / `-q` | off | Suppress terminal output |

---

## Project Structure

```
network_scanner/
├── main.py                        Entry point – CLI (argparse + tqdm)
├── requirements.txt
├── README.md
│
├── core/
│   ├── scanner.py                 Phase 1 (discovery) + Phase 2 (port scan)
│   ├── vuln_flagger.py            Phase 3 – Vulnerability flagging engine
│   └── vuln_db.json               Knowledge base: risky ports, version sigs
│
├── reports/
│   └── report_generator.py        Phase 4 – PDF (ReportLab) + JSON output
│
├── utils/
│   ├── logger.py                  Rotating file + coloured console logger
│   ├── validator.py               IP / CIDR / hostname input sanitisation
│   └── progress.py                tqdm wrapper + GUI-ready ProgressTracker
│
├── tests/
│   ├── test_scanner.py            Phase 1 + 2 unit tests
│   ├── test_vuln_flagger.py       Phase 3 unit tests
│   └── test_report_generator.py   Phase 4 unit tests
│
└── logs/
    └── scanner.log                Daily-rotating scan log
```

---

## Phases

| Phase | Module | Description |
|-------|--------|-------------|
| 1 | `core/scanner.py` → `discover_hosts()` | ICMP/ARP host discovery |
| 2 | `core/scanner.py` → `scan_services()` | TCP/UDP port scan + version detection |
| 3 | `core/vuln_flagger.py` → `flag()` | Passive vulnerability flagging (CE-aligned) |
| 4 | `reports/report_generator.py` | PDF + JSON report generation |

---

## Legal Notice

This tool performs **passive scanning only**.  
No exploitation, credential attacks, or payload injections are attempted.  
All use must comply with the **Computer Misuse Act 1990 (UK)**.  
Only scan networks for which you have **explicit written authorisation**.

---

## UK Cyber Essentials Controls Covered

| Control | Name | Scanner Coverage |
|---------|------|-----------------|
| CE-A1 | Firewalls | Detects exposed services that should be blocked |
| CE-A2/A3 | Secure Configuration | Flags insecure defaults, legacy protocols |
| CE-A5 | User Access Control | Flags default-credential services |

---

## Running Tests

```bash
# From the project root
python -m unittest discover -s tests -v
```
