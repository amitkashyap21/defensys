#!/usr/bin/env python3
"""
DefenSys — Configuration Backup & Rollback Utility
Lead Maintainer: Member 4
"""

from datetime import datetime
import os
import shutil
from typing import Optional
from utils import logger

BACKUP_DIR = os.path.join("data", "backups")


def create_backup(target_path: str) -> Optional[str]:
    """
    Creates a timestamped backup of a configuration file or directory.
    Returns the backup path, or None if target is virtual (e.g. 'active_firewall').
    """
    if not target_path or not os.path.exists(target_path):
        logger.warn(f"No physical file at '{target_path}' to snapshot (virtual/dynamic target).")
        return None

    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = target_path.strip("/").replace("/", "_")
    backup_path = os.path.join(BACKUP_DIR, f"{safe_name}.bak_{timestamp}")

    if os.path.isdir(target_path):
        shutil.copytree(target_path, backup_path)
    else:
        shutil.copy2(target_path, backup_path)

    logger.info(f"Snapshot saved: {target_path} -> {backup_path}")
    return backup_path


def restore_backup(backup_path: Optional[str], target_path: str) -> bool:
    """Restores a snapshot back to target_path on verification failure."""
    if not backup_path or not os.path.exists(backup_path):
        logger.warn(f"No snapshot available to restore for '{target_path}'.")
        return False

    try:
        if os.path.isdir(backup_path):
            if os.path.exists(target_path):
                shutil.rmtree(target_path)
            shutil.copytree(backup_path, target_path)
        else:
            shutil.copy2(backup_path, target_path)
        logger.warn(f"ROLLBACK COMPLETE: Restored {target_path} from {backup_path}")
        return True
    except OSError as exc:
        logger.error(f"Rollback failed for {target_path}: {exc}")
        return False