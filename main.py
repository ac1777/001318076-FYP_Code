"""
main.py
-------
Lightweight Network Vulnerability Scanner – Final CLI (All Phases)

Phase 1  Host Discovery         ICMP/ARP probes, live host detection
Phase 2  Port Scan & Services   TCP/UDP scanning, version detection
Phase 3  Vulnerability Flagging Cyber Essentials aligned, passive only
Phase 4  Report Generation      PDF (non-technical) + JSON output

Usage
─────
  sudo python main.py --target 192.168.1.0/24 --scan quick
  sudo python main.py --target 10.0.0.1 --scan full --workers 20
  sudo python main.py --target 10.0.0.5 --scan quick --pdf --org "Acme Ltd"
  sudo python main.py --target 10.0.0.5 --scan quick --pdf --json --output-dir ./reports

Author : Mohammed Amaan Chowdhury (001318076)
"""

import argparse
import json
import os
import sys
import time

from core.scanner import Scanner, ScannerPermissionError, ScannerValidationError
from core.vuln_flagger import VulnFlagger
from reports.report_generator import ReportGenerator
from utils.logger import get_logger
from utils.progress import ProgressTracker

logger = get_logger(__name__)

BANNER = r"""
  _     _   _ __   ____  ____
 | |   | \ | |\ \ / /\ \/ / ___|
 | |   |  \| | \ V /  \  /\___ \
 | |___| |\  |  | |   /  \ ___) |
 |_____|_| \_|  |_|  /_/\_\____/

 Lightweight Network Vulnerability Scanner
 FYP | Mohammed Amaan Chowdhury (001318076)
 University of Greenwich
"""

LEGAL = (
    "\n  [!] LEGAL NOTICE: Passive scanning only. No exploits attempted.\n"
    "      Ensure you have written authorisation before scanning any network.\n"
    "      Computer Misuse Act 1990 (UK) applies.\n"
)

SEV_COL = {
    "CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
    "MEDIUM":   "\033[0;33m", "LOW":  "\033[0;36m",
    "INFO":     "\033[0;37m", "RESET": "\033[0m",
}


def col(sev: str, text: str) -> str:
    if hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
        return f"{SEV_COL.get(sev, '')}{text}{SEV_COL['RESET']}"
    return text


# ── Argument parser ───────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lnvs",
        description="Lightweight Network Vulnerability Scanner (FYP)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python main.py --target 192.168.1.0/24
  sudo python main.py --target 192.168.1.0/24 --scan quick
  sudo python main.py --target 192.168.1.0/24 --scan quick --pdf --org "My Company"
  sudo python main.py --target 10.0.0.5 --scan full --workers 20 --pdf --json
        """,
    )

    # ── Scan target ───────────────────────────────────────────────────────────
    scan_grp = p.add_argument_group("Scan Options")
    scan_grp.add_argument(
        "--target", "-t", required=True,
        metavar="TARGET",
        help="IP address, CIDR range (e.g. 192.168.1.0/24), or hostname.",
    )
    scan_grp.add_argument(
        "--mode", "-m",
        choices=["auto", "icmp", "arp"], default="auto",
        help="Phase-1 host discovery mode. (default: auto)",
    )
    scan_grp.add_argument(
        "--scan", "-s",
        choices=["quick", "full"], default=None,
        metavar="TYPE",
        help="Phase-2 port scan: 'quick' (top 100 ports) or 'full' (all 65535). "
             "Omit to run host discovery only.",
    )
    scan_grp.add_argument(
        "--workers", "-w",
        type=int, default=10, metavar="N",
        help="Max parallel scan threads for Phase-2. (default: 10)",
    )
    scan_grp.add_argument(
        "--timeout",
        type=int, default=120, metavar="SECS",
        help="Per-host scan timeout in seconds. (default: 120)",
    )
    scan_grp.add_argument(
        "--no-flag",
        action="store_true",
        help="Skip Phase-3 vulnerability flagging.",
    )

    # ── Output / reporting ────────────────────────────────────────────────────
    out_grp = p.add_argument_group("Output Options")
    out_grp.add_argument(
        "--pdf",
        action="store_true",
        help="Generate a non-technical PDF report (requires: pip install reportlab).",
    )
    out_grp.add_argument(
        "--json",
        action="store_true",
        help="Generate a structured JSON report.",
    )
    out_grp.add_argument(
        "--output-dir", "-d",
        default="output_reports", metavar="DIR",
        help="Directory for generated reports. (default: output_reports)",
    )
    out_grp.add_argument(
        "--org",
        default="Unknown Organisation", metavar="NAME",
        help="Organisation name printed on the PDF cover page.",
    )
    out_grp.add_argument(
        "--scanned-by",
        default="Network Scanner FYP", metavar="NAME",
        help="Name shown as the scan operator in the report.",
    )

    # ── Misc ──────────────────────────────────────────────────────────────────
    misc_grp = p.add_argument_group("Misc")
    misc_grp.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress progress bar and most terminal output (errors still shown).",
    )
    return p


# ── Console output helpers ────────────────────────────────────────────────────

def print_discovery(result: dict, quiet: bool) -> None:
    if quiet:
        return
    hosts = result.get("hosts_up", [])
    print(f"\n  {'─'*54}")
    print(f"  Phase 1 – Host Discovery  |  {result.get('target','')}")
    print(f"  {'─'*54}")
    print(f"  Duration : {result.get('duration_s','?')}s  "
          f"Hosts up: {len(hosts)}")
    print(f"  {'─'*54}")
    for h in hosts:
        mac  = f"  MAC: {h['mac']}" if h.get("mac") else ""
        name = f"  ({h['hostname']})" if h.get("hostname") else ""
        print(f"  [UP]  {h['ip']}{name}{mac}")
    print(f"  {'─'*54}\n")


def print_services(summary: dict, quiet: bool) -> None:
    if quiet:
        return
    print(f"\n  {'='*54}")
    print(f"  Phase 2 – {summary.get('scan_type','').upper()} Scan")
    print(f"  {'='*54}")
    for host in summary.get("results", []):
        print(f"\n  +-- {host['ip']}  {host.get('hostname','')}")
        for p in host["ports"]["open"]:
            ver = f"{p['product']} {p['version']}".strip()
            print(f"  |  [OPEN]      {p['proto'].upper():<4} "
                  f"{p['port']:<6} {p['service']:<14} {ver}")
        for p in host["ports"]["ambiguous"]:
            print(f"  |  [AMBIGUOUS] {p['proto'].upper():<4} "
                  f"{p['port']:<6} {p['service']:<14} state={p['state']}")
        n_open = len(host["ports"]["open"])
        n_amb  = len(host["ports"]["ambiguous"])
        print(f"  |  open={n_open}  ambiguous={n_amb}  "
              f"time={host.get('duration_s','?')}s")
    print()


def print_findings(flag_summary, quiet: bool) -> None:
    if quiet:
        return
    print(f"\n  {'#'*54}")
    print("  Phase 3 – Vulnerability Findings")
    print(f"  {'#'*54}")
    total = flag_summary.total_findings
    if total == 0:
        print("  No vulnerability findings.\n")
        return
    print(
        f"  Total: {total}  "
        f"{col('CRITICAL','CRIT')}:{flag_summary.critical}  "
        f"{col('HIGH','HIGH')}:{flag_summary.high}  "
        f"{col('MEDIUM','MED')}:{flag_summary.medium}  "
        f"{col('LOW','LOW')}:{flag_summary.low}  "
        f"INFO:{flag_summary.info}"
    )
    print()
    for host_result in flag_summary.hosts:
        if not host_result.findings:
            continue
        print(f"  {host_result.host}  {host_result.hostname}")
        print(f"  {'─'*52}")
        for f in host_result.findings:
            sev_str = col(f.severity, f"[{f.severity:<8}]")
            print(f"  {sev_str} {f.port}/{f.proto}  {f.title}")
            print(f"             Fix: {f.recommendation[:80]}"
                  f"{'...' if len(f.recommendation) > 80 else ''}")
            if f.cve_references:
                print(f"             CVE: {', '.join(f.cve_references)}")
            print()
    print(f"  {flag_summary.passive_only_statement[:90]}...\n")


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    print(BANNER)
    print(LEGAL)

    parser = build_parser()
    args = parser.parse_args()

    tracker = ProgressTracker(silent=args.quiet)
    tracker.start()

    output_data: dict = {}
    report_gen = ReportGenerator(
        output_dir=args.output_dir,
        organisation=args.org,
        scanned_by=args.scanned_by,
    )

    # ── Phase 1: Host Discovery ───────────────────────────────────────────────
    tracker.advance(0)
    try:
        scanner = Scanner(
            discovery_mode=args.mode,
            timeout=args.timeout,
            max_workers=args.workers,
        )
        discovery = scanner.discover_hosts(args.target)
    except (ScannerPermissionError, ScannerValidationError) as exc:
        tracker.error(str(exc))
        return 1

    if discovery.get("error"):
        tracker.error(f"Discovery failed: {discovery['error']}")
        return 1

    print_discovery(discovery, args.quiet)
    output_data["phase1_discovery"] = discovery

    live_ips = [h["ip"] for h in discovery.get("hosts_up", [])]

    # ── Phase 2: Port Scan ────────────────────────────────────────────────────
    service_summary = None
    if args.scan and live_ips:
        tracker.advance(1)
        try:
            service_summary = scanner.scan_services(live_ips, scan_type=args.scan)
        except (ScannerPermissionError, ScannerValidationError) as exc:
            tracker.error(str(exc))
            return 1
        print_services(service_summary, args.quiet)
        output_data["phase2_services"] = service_summary
    elif args.scan and not live_ips:
        if not args.quiet:
            print("  No live hosts found – skipping Phase 2/3.\n")

    # ── Phase 3: Vulnerability Flagging ──────────────────────────────────────
    flag_summary = None
    if service_summary and not args.no_flag:
        tracker.advance(2)
        flagger = VulnFlagger()
        flag_summary = flagger.flag(service_summary)
        print_findings(flag_summary, args.quiet)
        output_data["phase3_findings"] = flag_summary.to_dict()

    # ── Phase 4: Report Generation ────────────────────────────────────────────
    tracker.advance(3)
    ts = time.strftime("%Y%m%d_%H%M%S")
    generated_files = []

    if args.json or (not args.pdf and not args.json and service_summary):
        # Always write JSON if no explicit flag but a scan was done
        json_path = report_gen.generate_json(output_data, f"scan_report_{ts}.json")
        generated_files.append(("JSON", json_path))

    if args.json:
        json_path = report_gen.generate_json(output_data, f"scan_report_{ts}.json")
        if ("JSON", json_path) not in generated_files:
            generated_files.append(("JSON", json_path))

    if args.pdf:
        try:
            pdf_path = report_gen.generate_pdf(output_data, f"scan_report_{ts}.pdf")
            generated_files.append(("PDF", pdf_path))
        except ImportError as exc:
            logger.warning("PDF generation skipped: %s", exc)
            if not args.quiet:
                print(f"\n  [!] PDF skipped – {exc}\n"
                      "      Install with: pip install reportlab\n")

    tracker.finish()

    if generated_files and not args.quiet:
        print("\n  Generated reports:")
        for fmt, path in generated_files:
            print(f"    [{fmt}] {path}")
        print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
