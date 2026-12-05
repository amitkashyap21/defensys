#!/usr/bin/env python3
"""
DefenSys — Main CLI Controller & Orchestration Engine
Lead Maintainer: Member 4
"""

import argparse
from datetime import datetime, timezone
import json
import os
import sys
from typing import Any, Dict, List

from modules import module1_system, module2_network, module3_remediation, module4_analyst
from utils import logger

DATA_DIR = "data"
FINDINGS_FILE = os.path.join(DATA_DIR, "findings.json")
HISTORY_FILE = os.path.join(DATA_DIR, "scan_history.json")
REPORT_FILE = os.path.join(DATA_DIR, "report.json")

SEVERITY_PENALTIES = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}


def compute_risk_summary(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Deterministic baseline risk scorer and local attack-path correlator
    (operates standalone without external AI API keys).
    """
    score = 100
    failed = [f for f in findings if f.get("status") == "FAILED"]
    rule_ids = {f.get("rule_id") for f in failed}

    for f in failed:
        score -= SEVERITY_PENALTIES.get(f.get("severity", "LOW").upper(), 5)
    score = max(0, score)

    attack_paths = []
    if "NET_FW_001" in rule_ids and "SYS_SSH_001" in rule_ids:
        attack_paths.append(
            "CRITICAL CHAIN: Inactive Firewall (NET_FW_001) -> Exposed Port 22 -> Root SSH Login Allowed (SYS_SSH_001)"
        )
    if "SYS_SSH_002" in rule_ids and ("NET_FW_001" in rule_ids or "NET_FW_006" in rule_ids):
        attack_paths.append(
            "BRUTE-FORCE VECTOR: Unrestricted SSH Exposure + Password Auth Enabled (SYS_SSH_002)"
        )
    if "NET_FW_002" in rule_ids and "NET_FW_001" in rule_ids:
        attack_paths.append(
            "DATA EXFILTRATION VECTOR: Wildcard Database Binding (NET_FW_002) + No Perimeter Firewall (NET_FW_001)"
        )
    if "SYS_SUID_001" in rule_ids:
        attack_paths.append(
            "LOCAL PRIVESC VECTOR: Suspicious SUID/SGID Binaries Present (SYS_SUID_001)"
        )

    risk_level = (
        "CRITICAL" if score < 40 else
        "HIGH" if score < 70 else
        "MODERATE" if score < 90 else
        "LOW"
    )

    return {
        "security_score": score,
        "risk_level": risk_level,
        "total_checks": len(findings),
        "passed_count": len(findings) - len(failed),
        "failed_count": len(failed),
        "attack_paths": attack_paths,
    }


def update_scan_history(metadata: Dict[str, Any], summary: Dict[str, Any]) -> None:
    """Appends scan score to data/scan_history.json and reports drift vs previous scan."""
    os.makedirs(DATA_DIR, exist_ok=True)
    history: List[Dict[str, Any]] = []

    if os.path.isfile(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
                if isinstance(loaded, list):
                    history = loaded
        except (OSError, json.JSONDecodeError):
            history = []

    if history:
        prev_score = history[-1].get("security_score", summary["security_score"])
        delta = summary["security_score"] - prev_score
        if delta > 0:
            logger.success(
                f"Security Drift: +{delta} points improvement since last scan ({prev_score} -> {summary['security_score']})"
            )
        elif delta < 0:
            logger.warn(
                f"Security Drift: {delta} points regression since last scan ({prev_score} -> {summary['security_score']})"
            )
        else:
            logger.info(f"Security Drift: No score change since last scan ({summary['security_score']}/100)")

    history.append({
        "timestamp": metadata.get("timestamp", datetime.now(timezone.utc).isoformat()),
        "hostname": metadata.get("hostname", "unknown"),
        "security_score": summary["security_score"],
        "risk_level": summary["risk_level"],
        "failed_count": summary["failed_count"],
    })

    with open(HISTORY_FILE, "w", encoding="utf-8") as handle:
        json.dump(history, handle, indent=2)


def run_full_audit(mock_insecure: bool = False, run_ai: bool = True) -> Dict[str, Any]:
    """Runs Module 1 and Module 2, writes data/findings.json, and prints report."""
    is_windows = os.name == "nt"
    if is_windows and not mock_insecure:
        logger.warn("Windows host detected — automatically switching to Linux mock-insecure simulation mode.")
        mock_insecure = True

    if mock_insecure:
        logger.warn("Running in MOCK-INSECURE simulation mode (safe for live demo without root changes).")
        os_meta = {
            "hostname": "kali-sec-node",
            "os_name": "Kali Linux (Simulated)",
            "os_family": "debian",
            "kernel_version": "6.8.0-kali",
        }
        metadata = module1_system.build_scan_metadata(os_info=os_meta)
        mod1 = module1_system.SystemAuditor(
            mock_mode=True,
            mock_ssh_config="PermitRootLogin yes\nPasswordAuthentication yes\nPubkeyAuthentication no\n",
            mock_file_stats={
                "/etc/shadow": module1_system.FilePermissionInfo("/etc/shadow", True, 0o666, 0, 0),
                "/etc/passwd": module1_system.FilePermissionInfo("/etc/passwd", True, 0o644, 0, 0),
                "/etc/sudoers": module1_system.FilePermissionInfo("/etc/sudoers", True, 0o440, 0, 0),
            },
            mock_suid_binaries=["/usr/bin/nmap"],
        )
        mod2 = module2_network.NetworkAuditor(
            mock_mode=True,
            mock_firewall=module2_network.FirewallInfo(
                manager="ufw", is_installed=True, is_active=False, default_inbound_policy="ACCEPT"
            ),
            mock_sockets=[
                module2_network.ListeningSocket("tcp", "0.0.0.0", 22, "sshd", 842),
                module2_network.ListeningSocket("tcp", "0.0.0.0", 3306, "mysqld", 1120),
            ],
        )
        findings = mod1.audit_system() + mod2.audit_network()
    else:
        metadata = module1_system.build_scan_metadata()
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            logger.warn("Not running as root. Some checks (/etc/shadow, ss -p) may have limited visibility.")
        logger.info("Executing Module 1: System, SSH & Auth Auditor...")
        findings_m1 = module1_system.run_audit()
        logger.info("Executing Module 2: Network & Firewall Auditor...")
        findings_m2 = module2_network.run_audit()
        findings = findings_m1 + findings_m2

    os.makedirs(DATA_DIR, exist_ok=True)
    payload = {
        "scan_metadata": metadata,
        "findings": findings,
    }
    with open(FINDINGS_FILE, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    summary = compute_risk_summary(findings)

    logger.banner("DEFENSYS SECURITY AUDIT REPORT")
    print(f"Host         : {metadata['hostname']} ({metadata['os_name']})")
    print(f"SecurityScore: {summary['security_score']}/100 ({summary['risk_level']} RISK)")
    print(f"Checks       : {summary['passed_count']} Passed | {summary['failed_count']} Failed")
    print("------------------------------------------------------------")

    for f in findings:
        tag = "[PASS]" if f["status"] == "PASSED" else "[FAIL]"
        sev = logger.severity_badge(f["severity"])
        print(f"{tag} {sev} {f['rule_id']} — {f['check_name']}")
        if f["status"] == "FAILED":
            print(f"       Current : {f['current_value']}")
            print(f"       Expected: {f['expected_value']}")

    if summary["attack_paths"]:
        print("\n[!] CORRELATED ATTACK PATHS DETECTED:")
        for path in summary["attack_paths"]:
            print(f"    -> {path}")

    print("------------------------------------------------------------")
    update_scan_history(metadata, summary)
    if run_ai:
        report = module4_analyst.run_analysis(
            payload=payload,
            findings_path=FINDINGS_FILE,
            output_path=REPORT_FILE,
        )
        if report is not None:
            logger.success(f"Module 4 analysis report written to {REPORT_FILE}")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="DefenSys — Linux Security Auditing & Remediation CLI")
    parser.add_argument("--audit", action="store_true", help="Run Module 1 & 2 system and network audit")
    parser.add_argument("--analyze", action="store_true", help="Run Module 4 AI risk analysis on existing findings")
    parser.add_argument("--remediate", action="store_true", help="Run Module 3 safe remediation engine")
    parser.add_argument("--mock-insecure", action="store_true", help="Run audit using simulated insecure host data")
    parser.add_argument("--dry-run", action="store_true", help="Simulate remediation scripts without modifying system")
    parser.add_argument("--yes", action="store_true", help="Auto-approve remediation prompts")
    args = parser.parse_args()

    if not args.audit and not args.remediate and not args.analyze:
        parser.print_help()
        sys.exit(0)

    payload = None
    if args.audit:
        payload = run_full_audit(mock_insecure=args.mock_insecure)

    if args.analyze and not args.audit:
        report = module4_analyst.run_analysis(
            findings_path=FINDINGS_FILE,
            output_path=REPORT_FILE,
        )
        if report is None:
            sys.exit(1)
        logger.success(f"Module 4 analysis report written to {REPORT_FILE}")

    if args.remediate:
        if payload is None:
            if not os.path.isfile(FINDINGS_FILE):
                logger.error(f"No {FINDINGS_FILE} found. Run with --audit first.")
                sys.exit(1)
            with open(FINDINGS_FILE, "r", encoding="utf-8") as handle:
                payload = json.load(handle)

        effective_dry_run = args.dry_run
        if os.name == "nt" and not effective_dry_run:
            logger.warn("Windows host detected — automatically enabling --dry-run for Bash remediation scripts.")
            effective_dry_run = True

        logger.banner("DEFENSYS SAFE REMEDIATION ENGINE (MODULE 3)")
        res = module3_remediation.run_remediation(
            payload.get("findings", []),
            auto_approve=args.yes,
            dry_run=effective_dry_run,
        )
        if res["applied"] and not effective_dry_run and not args.mock_insecure:
            logger.info("Re-running post-remediation audit to verify score improvement...")
            run_full_audit(mock_insecure=False)


if __name__ == "__main__":
    main()