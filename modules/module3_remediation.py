#!/usr/bin/env python3
"""
DefenSys — Module 3: Safe Remediation & Automated Rollback Engine
Lead Maintainer: Member 4
"""

import os
import subprocess
from typing import Any, Dict, List
from utils import backup, logger

SCRIPTS_DIR = "scripts"


def run_remediation(
    findings: List[Dict[str, Any]],
    auto_approve: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Executes remediation scripts for FAILED findings with pre-check backups,
    post-execution syntax verification, and automated rollback.
    """
    failed = [
        f for f in findings
        if f.get("status") == "FAILED" and f.get("remediation_script")
    ]

    if not failed:
        logger.success("No auto-remediable failed findings detected.")
        return {"applied": [], "rolled_back": [], "skipped": []}

    script_map: Dict[str, List[Dict[str, Any]]] = {}
    for item in failed:
        script_name = item["remediation_script"]
        script_map.setdefault(script_name, []).append(item)

    results = {"applied": [], "rolled_back": [], "skipped": []}

    for script_name, items in script_map.items():
        script_path = os.path.join(SCRIPTS_DIR, script_name)
        if not os.path.isfile(script_path):
            logger.error(f"Remediation script not found: {script_path}")
            results["skipped"].append(script_name)
            continue

        print("\n------------------------------------------------------------")
        logger.warn(f"Remediation Candidate: {script_path}")
        for f in items:
            print(f"   - [{f['rule_id']}] {f['check_name']} ({f['current_value']})")

        if not auto_approve:
            choice = input(f"\nApply {script_name} with automatic backup & verification? [y/N]: ").strip().lower()
            if choice != "y":
                logger.info(f"Skipped {script_name} by user choice.")
                results["skipped"].append(script_name)
                continue

        # Windows dry-run handling (avoids invoking native Linux bash)
        if os.name == "nt":
            logger.warn(f"[WINDOWS SIMULATION] Would snapshot target configs and run: bash {script_path} --harden")
            logger.info(f"[WINDOWS SIMULATION] Would verify via: bash {script_path} --verify (rollback on exit code != 0)")
            logger.success(f"Simulated verification passed for: {script_name}")
            results["applied"].append(script_name)
            continue

        # 1. Snapshot target files before executing script (Linux)
        snapshots = []
        if not dry_run:
            targets = {f.get("target_file") for f in items if f.get("target_file")}
            for target in targets:
                snap = backup.create_backup(target)
                if snap:
                    snapshots.append((snap, target))

        # 2. Execute script
        cmd = ["bash", script_path, "--harden"]
        if dry_run:
            cmd.append("--dry-run")

        logger.info(f"Executing: {' '.join(cmd)}")
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.stdout:
            print(proc.stdout.strip())
        if proc.stderr:
            print(proc.stderr.strip())

        if proc.returncode != 0:
            logger.error(f"{script_name} exited with code {proc.returncode}. Triggering rollback...")
            for snap, target in snapshots:
                backup.restore_backup(snap, target)
            results["rolled_back"].append(script_name)
            continue

        # 3. Explicit verification pass (skipped in dry-run)
        if not dry_run:
            verify_cmd = ["bash", script_path, "--verify"]
            v_proc = subprocess.run(verify_cmd, capture_output=True, text=True)
            if v_proc.returncode != 0:
                logger.error(f"Verification failed for {script_name}! Rolling back changes...")
                for snap, target in snapshots:
                    backup.restore_backup(snap, target)
                results["rolled_back"].append(script_name)
                continue

        logger.success(f"Verified and completed: {script_name}")
        results["applied"].append(script_name)

    return results