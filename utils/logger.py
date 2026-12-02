#!/usr/bin/env python3
"""
DefenSys — Terminal Output & Formatting Utility
Lead Maintainer: Member 4
"""

import sys


class Colors:
    ENABLED = sys.stdout.isatty()
    RESET = "\033[0m" if ENABLED else ""
    BOLD = "\033[1m" if ENABLED else ""
    RED = "\033[91m" if ENABLED else ""
    GREEN = "\033[92m" if ENABLED else ""
    YELLOW = "\033[93m" if ENABLED else ""
    BLUE = "\033[94m" if ENABLED else ""
    CYAN = "\033[96m" if ENABLED else ""


def banner(title: str) -> None:
    line = "=" * 60
    print(f"\n{Colors.CYAN}{Colors.BOLD}{line}\n  {title}\n{line}{Colors.RESET}")


def info(msg: str) -> None:
    print(f"{Colors.BLUE}[+]{Colors.RESET} {msg}")


def success(msg: str) -> None:
    print(f"{Colors.GREEN}[OK]{Colors.RESET} {msg}")


def warn(msg: str) -> None:
    print(f"{Colors.YELLOW}[!]{Colors.RESET} {msg}")


def error(msg: str) -> None:
    print(f"{Colors.RED}[ERROR]{Colors.RESET} {msg}", file=sys.stderr)


def severity_badge(severity: str) -> str:
    sev = severity.upper()
    if sev == "CRITICAL":
        return f"{Colors.RED}{Colors.BOLD}[CRITICAL]{Colors.RESET}"
    if sev == "HIGH":
        return f"{Colors.RED}[HIGH]{Colors.RESET}"
    if sev == "MEDIUM":
        return f"{Colors.YELLOW}[MEDIUM]{Colors.RESET}"
    return f"{Colors.CYAN}[{sev}]{Colors.RESET}"