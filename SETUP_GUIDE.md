# Setup Guide — Lightweight Network Vulnerability Scanner
**Mohammed Amaan Chowdhury (001318076)**
University of Greenwich | FYP 2025/26

This guide walks through everything needed to get the scanner running from scratch on Windows. It covers what to install, errors that came up during setup, how they were fixed, and how to run a full scan with a test virtual machine. If you follow this step by step it should work without any issues.

---

## What You Need Before Starting

- Windows 10 or 11
- Python 3.10 or newer (3.13 was used during development)
- Internet connection for downloads
- PowerShell (run as Administrator for scanning)

---

## Step 1 — Clone or Download the Project

If you have Git installed:

```bash
git clone https://github.com/your-repo/network_scanner.git
cd network_scanner
```

Or just download the ZIP from the repository and unzip it somewhere easy to find, like:
```
C:\Users\YourName\Documents\network_scanner
```

---

## Step 2 — Install Python

Go to **python.org/downloads** and download the latest Python 3.x installer for Windows.

When installing:
- Tick **"Add Python to PATH"** — this is important, do not skip this
- Click Install Now

To confirm it worked, open PowerShell and run:
```
python --version
```
It should print something like `Python 3.13.9`.

---

## Step 3 — Install Nmap (the scanning engine)

The scanner uses python-nmap which is just a Python wrapper. The actual Nmap binary still needs to be installed separately on your system.

Go to **nmap.org/download** → download the **Windows self-installer** (the `.exe` file) → run it and click through the installer. It adds Nmap to your PATH automatically.

To confirm:
```
nmap --version
```
Should print something like `Nmap version 7.95`.

**Error we hit:** When running the scanner inside the VS Code terminal, it kept saying `nmap program was not found in path` even though Nmap was installed. This is because the VS Code terminal sometimes has a different PATH to a regular PowerShell window. The fix was simple — just run everything from a normal PowerShell window opened outside of VS Code.

---

## Step 4 — Install Python Dependencies

Navigate to the project folder in PowerShell:
```
cd "C:\Users\YourName\Documents\network_scanner"
```

Then install all required packages:
```
pip install -r requirements.txt
```

This installs three things:
- **python-nmap** — the Python interface to the Nmap binary
- **reportlab** — used to generate the PDF reports
- **tqdm** — used for the progress bar in the terminal

**Error we hit:** `ModuleNotFoundError: No module named 'nmap'` when running pytest. This happened because python-nmap had not been installed yet. Running `pip install python-nmap` fixed it.

**Error we hit:** `ModuleNotFoundError: No module named 'docx'` when running the report generation script. Fixed by running `pip install python-docx`.

To confirm everything installed correctly:
```
python -c "import nmap, reportlab, tqdm; print('all good')"
```

---

## Step 5 — Set Up a Test Virtual Machine (Metasploitable 2)

For a proper test you need something to scan. Scanning your own machine works but gives limited results. Metasploitable 2 is a deliberately vulnerable Linux VM that is commonly used in university security courses. It is legal to scan because you own it.

### Install VirtualBox

Go to **virtualbox.org** → download the Windows installer → run it.

### Download Metasploitable 2

Go to:
```
https://sourceforge.net/projects/metasploitable/files/Metasploitable2/
```
Download `Metasploitable2-Linux.zip` → unzip it. You will get a folder with a `.vmdk` file inside.

### Create the VM

1. Open VirtualBox → click **New**
2. Click **Expert Mode** at the bottom
3. Fill in:
   - Name: Metasploitable2
   - Type: Linux
   - Version: Ubuntu (32-bit)
   - Memory: 512 MB
4. Under Hard disk → select **Use an existing virtual hard disk file**
5. Click the folder icon → browse to the `.vmdk` file → click Create

### Set Network to Host-Only

1. Click the VM → Settings → Network
2. Change **Attached to** from NAT to **Host-only Adapter**
3. Click OK

This makes the VM reachable from your Windows machine but not exposed to the internet.

### Boot and Find the IP

1. Click Start (green arrow)
2. Wait about 30 seconds for it to boot
3. Log in with: username `msfadmin`, password `msfadmin`
4. Run `ip addr` to find the IP address
5. Look for the line starting with `inet` under `eth0` — it will be something like `192.168.56.101`

---

## Step 6 — Run the Scanner

Open **PowerShell as Administrator** (right-click PowerShell → Run as Administrator). Navigate to the project folder:

```
cd "C:\Users\YourName\Documents\network_scanner"
```

Run a full scan with PDF report:
```
python main.py --target 192.168.56.101 --scan quick --pdf --org "FYP Evaluation"
```

Replace `192.168.56.101` with whatever IP your Metasploitable VM showed.

You will see four phases run in the terminal:
- Phase 1: Host discovery — finds the VM on the network
- Phase 2: Port scan — scans the top 100 ports, detects services and versions
- Phase 3: Vulnerability flagging — checks findings against the knowledge base
- Phase 4: Report generation — saves a PDF to the `output_reports/` folder

The whole thing takes around 30–60 seconds for a single host with the quick profile.

---

## Step 7 — Run the Unit Tests

```
python -m pytest tests/ -v
```

Expected output: **74 tests collected**, a mix of PASSED and SKIPPED (the PDF tests skip if ReportLab is not installed, but it is so they should run too).

**Error we hit:** Two tests were failing with `nmap program was not found in path`. This was because those specific tests were not fully mocking the Nmap binary lookup. Once Nmap was installed correctly on the system PATH and PowerShell was restarted, all tests passed.

---

## Step 8 — View the Reports

After a scan, reports are saved in `output_reports/` with a timestamp in the filename, for example:
```
output_reports/scan_report_20260325_105240.pdf
```

Open the PDF in any PDF viewer. It contains:
- Cover page with scan date, target, and organisation name
- Executive summary of findings
- Per-host findings with severity, description, and recommendation
- Remediation checklist
- Cyber Essentials control mapping
- Legal notice

To generate a JSON report alongside the PDF, add `--json` to the command:
```
python main.py --target 192.168.56.101 --scan quick --pdf --json --org "FYP Evaluation"
```

---

## All CLI Flags

| Flag | Default | What it does |
|---|---|---|
| `--target` / `-t` | required | IP address, CIDR range, or hostname to scan |
| `--mode` / `-m` | `auto` | Discovery mode: `auto`, `icmp`, or `arp` |
| `--scan` / `-s` | off | Port scan type: `quick` (top 100) or `full` (all 65535) |
| `--workers` / `-w` | `10` | Number of parallel scan threads |
| `--timeout` | `120` | Per-host timeout in seconds |
| `--no-flag` | off | Skip Phase 3 vulnerability flagging |
| `--pdf` | off | Generate a PDF report |
| `--json` | off | Generate a JSON report |
| `--output-dir` / `-d` | `output_reports/` | Where to save reports |
| `--org` | Unknown Organisation | Organisation name shown on PDF cover |
| `--scanned-by` | Network Scanner FYP | Operator name shown on PDF |
| `--quiet` / `-q` | off | Suppress terminal output (still writes reports) |

---

## Common Errors and Fixes

| Error | Cause | Fix |
|---|---|---|
| `nmap program was not found in path` | Nmap binary not installed or terminal has wrong PATH | Install Nmap from nmap.org, restart PowerShell, run outside VS Code |
| `ModuleNotFoundError: No module named 'nmap'` | python-nmap not installed | `pip install python-nmap` |
| `ModuleNotFoundError: No module named 'reportlab'` | reportlab not installed | `pip install reportlab` |
| `ModuleNotFoundError: No module named 'docx'` | python-docx not installed | `pip install python-docx` |
| Tests fail with nmap path error | Nmap binary missing from system | Install Nmap, restart terminal |
| PDF tests skipped | ReportLab not installed | `pip install reportlab` |
| Scanner finds no hosts | VM on wrong network adapter | Set VirtualBox adapter to Host-only |
| `ipconfig` not found in Metasploitable | Linux uses `ifconfig` or `ip addr` | Run `ip addr` instead |

---

## Full Reinstall Checklist

If you are setting this up on a completely fresh machine, run through this list in order:

- [ ] Python 3.10+ installed with PATH option ticked
- [ ] Nmap installed from nmap.org (Windows installer)
- [ ] `pip install -r requirements.txt` completed without errors
- [ ] `nmap --version` works in PowerShell
- [ ] `python -c "import nmap, reportlab, tqdm; print('ok')"` prints ok
- [ ] VirtualBox installed
- [ ] Metasploitable 2 VM created with Host-only adapter
- [ ] VM boots and shows an IP on the eth0 interface
- [ ] `python -m pytest tests/ -v` shows 74 tests passing
- [ ] `python main.py --target <VM_IP> --scan quick --pdf --org "Test"` runs and saves a PDF

---

## Legal Notice

This tool is for use on networks and devices you own or have explicit written permission to scan. Scanning without authorisation is an offence under the Computer Misuse Act 1990 (UK). The tool displays this notice every time it runs and performs passive scanning only — no exploitation, no login attempts, no payload injection of any kind.
