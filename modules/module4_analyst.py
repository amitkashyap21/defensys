#!/usr/bin/env python3
"""
DefenSys — Module 4: AI Integration & Risk Analyst
Lead Maintainer: Member 3 (AI Integration & Risk Analyst Lead)

Scope & Capabilities:
- Deterministic security health scoring and severity/module breakdowns.
- Grounded Google Gemini (`google-genai`) attack-path analysis and
  prioritized (P0/P1/P2/P3) remediation roadmap generation.
- Strict anti-hallucination validation ensuring every attack path and
  remediation item maps exclusively to observed FAILED rule_ids.
- Graceful fallback to deterministic correlation when GEMINI_API_KEY is
  missing, SDK is unavailable, or API requests fail/timeout/malform.
- Structured JSON report generation at `data/report.json` and terminal output
  via `rich` (with plain-text fallback).
- Advisory only: never executes remediation scripts or mutates system config.
"""

from __future__ import annotations
from dotenv import load_dotenv

load_dotenv()
import argparse
from datetime import datetime, timezone
import json
import logging
import os
import re
import sys
import unittest
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from google import genai
    from google.genai import types as genai_types
    HAS_GENAI = True
except ImportError:
    genai = None  # type: ignore[assignment]
    genai_types = None  # type: ignore[assignment]
    HAS_GENAI = False

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    HAS_RICH = True
except ImportError:
    Console = None  # type: ignore[assignment]
    Panel = None  # type: ignore[assignment]
    Table = None  # type: ignore[assignment]
    HAS_RICH = False

try:
    from utils import logger as cli_logger
except ImportError:  # pragma: no cover - fallback when executed directly from modules/
    cli_logger = None  # type: ignore[assignment]


logger = logging.getLogger("defensys.module4")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(
        logging.Formatter(
            "[%(asctime)s] [%(levelname)s] [Module-4:Analyst] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)

DEFAULT_FINDINGS_PATH = os.path.join("data", "findings.json")
DEFAULT_REPORT_PATH = os.path.join("data", "report.json")
DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
DEFAULT_TIMEOUT_SECONDS = 30.0

SEVERITY_PENALTIES: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

PRIORITY_ORDER: Tuple[str, ...] = ("P0", "P1", "P2", "P3")

SEVERITY_TO_PRIORITY: Dict[str, str] = {
    "CRITICAL": "P0",
    "HIGH": "P1",
    "MEDIUM": "P2",
    "LOW": "P3",
    "INFO": "P3",
}


class FindingsLoadError(Exception):
    """Raised when findings.json is missing, unreadable, or structurally invalid."""


def _sanitize_error_message(message: str, api_key: Optional[str] = None) -> str:
    """Strip any API key fragments from error messages before logging or persisting."""
    cleaned = str(message)
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    cleaned = re.sub(r"AIza[0-9A-Za-z\-_]{10,}", "[REDACTED_KEY]", cleaned)
    return cleaned


def _resolve_api_key(explicit_key: Optional[str] = None) -> str:
    """Resolve GEMINI_API_KEY from explicit argument or environment variable."""
    if explicit_key is not None:
        return explicit_key.strip()
    return os.environ.get("GEMINI_API_KEY", "").strip()


def parse_findings_payload(
    payload: Any,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[str]]:
    """
    Validate and normalize a parsed findings payload.

    Returns (scan_metadata, valid_findings, validation_warnings).
    Raises FindingsLoadError if the top-level structure is invalid.
    """
    if not isinstance(payload, dict):
        raise FindingsLoadError("Findings payload must be a JSON object.")

    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise FindingsLoadError("Findings payload must contain a 'findings' list.")

    raw_meta = payload.get("scan_metadata")
    warnings: List[str] = []
    if isinstance(raw_meta, dict):
        scan_metadata = dict(raw_meta)
    else:
        scan_metadata = {}
        if raw_meta is not None:
            warnings.append("Invalid 'scan_metadata' field ignored; using empty metadata.")

    valid_findings: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            warnings.append(f"Skipped malformed finding at index {idx}: expected object.")
            continue
        rule_id = item.get("rule_id")
        status = item.get("status")
        if not isinstance(rule_id, str) or not rule_id.strip():
            warnings.append(f"Skipped finding at index {idx}: missing valid 'rule_id'.")
            continue
        if not isinstance(status, str) or status.upper() not in {"PASSED", "FAILED"}:
            warnings.append(
                f"Skipped finding '{rule_id}' at index {idx}: invalid status '{status}'."
            )
            continue

        normalized = dict(item)
        normalized["rule_id"] = rule_id.strip()
        normalized["status"] = status.upper()
        normalized["severity"] = str(item.get("severity", "LOW")).upper()
        normalized["module"] = str(item.get("module", "unknown"))
        normalized["check_name"] = str(item.get("check_name", rule_id.strip()))
        normalized["category"] = str(item.get("category", "General"))
        normalized["current_value"] = str(item.get("current_value", ""))
        normalized["expected_value"] = str(item.get("expected_value", ""))
        normalized["target_file"] = str(item.get("target_file", ""))
        normalized["remediation_script"] = str(item.get("remediation_script", ""))
        valid_findings.append(normalized)

    return scan_metadata, valid_findings, warnings


def load_findings(
    findings_path: str = DEFAULT_FINDINGS_PATH,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[str]]:
    """Load and validate findings JSON from disk."""
    if not os.path.isfile(findings_path):
        raise FindingsLoadError(f"Findings file not found: {findings_path}")

    try:
        with open(findings_path, "r", encoding="utf-8") as handle:
            raw_text = handle.read()
    except OSError as exc:
        raise FindingsLoadError(f"Unable to read findings file '{findings_path}': {exc}") from exc

    if not raw_text.strip():
        raise FindingsLoadError(f"Findings file is empty: {findings_path}")

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise FindingsLoadError(f"Malformed JSON in '{findings_path}': {exc}") from exc

    return parse_findings_payload(payload)


def calculate_health_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Deterministically calculate the security health score (0-100), risk level,
    letter grade, and severity/module breakdowns from audit findings.
    """
    score = 100
    severity_breakdown: Dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }
    module_breakdown: Dict[str, Dict[str, int]] = {}

    passed_count = 0
    failed_count = 0

    for item in findings:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", "")).upper()
        module = str(item.get("module", "unknown"))
        sev = str(item.get("severity", "LOW")).upper()

        mod_stats = module_breakdown.setdefault(module, {"passed": 0, "failed": 0})
        if status == "FAILED":
            failed_count += 1
            mod_stats["failed"] += 1
            penalty = SEVERITY_PENALTIES.get(sev, 5)
            score -= penalty
            if sev in severity_breakdown:
                severity_breakdown[sev] += 1
            else:
                severity_breakdown["LOW"] += 1
        elif status == "PASSED":
            passed_count += 1
            mod_stats["passed"] += 1

    score = max(0, min(100, score))

    if score < 40:
        risk_level = "CRITICAL"
    elif score < 70:
        risk_level = "HIGH"
    elif score < 90:
        risk_level = "MODERATE"
    else:
        risk_level = "LOW"

    if score >= 90:
        health_grade = "A"
    elif score >= 75:
        health_grade = "B"
    elif score >= 60:
        health_grade = "C"
    elif score >= 40:
        health_grade = "D"
    else:
        health_grade = "F"

    return {
        "security_score": score,
        "risk_level": risk_level,
        "health_grade": health_grade,
        "total_checks": passed_count + failed_count,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "severity_breakdown": severity_breakdown,
        "module_breakdown": module_breakdown,
    }


def correlate_baseline_attack_paths(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Build deterministic, evidence-backed attack paths solely from observed FAILED findings.
    Never invents vulnerabilities or rules absent from `findings`.
    """
    failed = [f for f in findings if str(f.get("status", "")).upper() == "FAILED"]
    rule_ids: Set[str] = {str(f.get("rule_id")) for f in failed if f.get("rule_id")}
    paths: List[Dict[str, Any]] = []

    if "NET_FW_001" in rule_ids and "SYS_SSH_001" in rule_ids:
        paths.append({
            "title": "Unauthenticated Perimeter to Root SSH Exposure",
            "severity": "CRITICAL",
            "involved_rule_ids": ["NET_FW_001", "SYS_SSH_001"],
            "chain_steps": [
                "Host firewall is inactive or missing (NET_FW_001), leaving inbound TCP/22 reachable.",
                "SSH permits direct root login (SYS_SSH_001), enabling direct privileged shell access if credentials or keys are compromised.",
            ],
            "impact": "Remote attacker can target root directly over the network without perimeter filtering.",
            "source": "deterministic",
        })

    if "SYS_SSH_002" in rule_ids and ("NET_FW_001" in rule_ids or "NET_FW_006" in rule_ids):
        involved = ["SYS_SSH_002"] + [r for r in ("NET_FW_001", "NET_FW_006") if r in rule_ids]
        paths.append({
            "title": "Unrestricted SSH Password Brute-Force Vector",
            "severity": "HIGH",
            "involved_rule_ids": involved,
            "chain_steps": [
                "SSH is reachable without active firewall restriction (NET_FW_001/NET_FW_006).",
                "SSH PasswordAuthentication is enabled (SYS_SSH_002), allowing automated credential stuffing and brute-force attacks.",
            ],
            "impact": "External attackers can automate password-guessing attacks against system accounts.",
            "source": "deterministic",
        })

    if "NET_FW_002" in rule_ids and "NET_FW_001" in rule_ids:
        paths.append({
            "title": "Direct Network Exposure of Database/Cache Service",
            "severity": "CRITICAL",
            "involved_rule_ids": ["NET_FW_001", "NET_FW_002"],
            "chain_steps": [
                "Host firewall is inactive (NET_FW_001), exposing listening internal services externally.",
                "Sensitive datastore port is bound to a wildcard interface (NET_FW_002).",
            ],
            "impact": "Unauthorized external clients may reach internal databases or caches directly for data exfiltration or RCE.",
            "source": "deterministic",
        })

    if "NET_FW_003" in rule_ids:
        involved = ["NET_FW_003"] + (["NET_FW_001"] if "NET_FW_001" in rule_ids else [])
        paths.append({
            "title": "Cleartext Protocol Credential & Session Interception",
            "severity": "HIGH",
            "involved_rule_ids": involved,
            "chain_steps": [
                "An unencrypted legacy/cleartext network service is actively listening (NET_FW_003).",
                "Network observers can intercept credentials or session payloads in transit.",
            ],
            "impact": "Credential theft and lateral movement via plaintext traffic sniffing.",
            "source": "deterministic",
        })

    perm_rules = [r for r in ("SYS_PERM_001", "SYS_PERM_003") if r in rule_ids]
    if perm_rules:
        paths.append({
            "title": "Weak Sensitive File Permissions Privilege Escalation",
            "severity": "CRITICAL",
            "involved_rule_ids": perm_rules,
            "chain_steps": [
                "Critical authentication/authorization file permissions are overly permissive (" + ", ".join(perm_rules) + ").",
                "Local unprivileged users may read password hashes or alter sudoers policy.",
            ],
            "impact": "Local privilege escalation to root via credential cracking or sudoers tampering.",
            "source": "deterministic",
        })

    if "SYS_SUID_001" in rule_ids:
        paths.append({
            "title": "Suspicious SUID/SGID Binary Privilege Escalation",
            "severity": "HIGH",
            "involved_rule_ids": ["SYS_SUID_001"],
            "chain_steps": [
                "One or more interpreter/network/shell binaries carry SUID/SGID bits (SYS_SUID_001).",
                "A local low-privilege user or compromised service can spawn an elevated shell.",
            ],
            "impact": "Immediate local privilege escalation after initial foothold.",
            "source": "deterministic",
        })

    return paths


def _default_recommended_steps(finding: Dict[str, Any]) -> List[str]:
    """Generate grounded, non-destructive advisory steps for a failed finding."""
    steps: List[str] = []
    target = finding.get("target_file") or "target configuration"
    expected = finding.get("expected_value") or "hardened baseline"
    script = finding.get("remediation_script") or ""

    steps.append(f"Inspect '{target}' (current: {finding.get('current_value', 'N/A')}).")
    steps.append(f"Enforce expected baseline: {expected}.")
    if script:
        steps.append(
            f"Optionally review and apply scripts/{script} via `python3 defensys.py --remediate --dry-run` before live execution."
        )
    return steps


def build_baseline_roadmap(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build a deterministic P0-P3 remediation roadmap from FAILED findings."""
    failed = [f for f in findings if str(f.get("status", "")).upper() == "FAILED"]
    items: List[Dict[str, Any]] = []

    for f in failed:
        sev = str(f.get("severity", "LOW")).upper()
        priority = SEVERITY_TO_PRIORITY.get(sev, "P3")
        items.append({
            "priority": priority,
            "rule_id": f["rule_id"],
            "severity": sev,
            "title": f.get("check_name", f["rule_id"]),
            "target_file": f.get("target_file", ""),
            "rationale": (
                f"{f.get('check_name', f['rule_id'])} failed with {sev} severity "
                f"({f.get('current_value', 'non-compliant')})."
            ),
            "recommended_steps": _default_recommended_steps(f),
            "remediation_script": f.get("remediation_script", ""),
            "source": "deterministic",
        })

    items.sort(
        key=lambda x: (
            PRIORITY_ORDER.index(x["priority"]) if x["priority"] in PRIORITY_ORDER else 99,
            SEVERITY_ORDER.get(x["severity"], 99),
            x["rule_id"],
        )
    )
    return items


def _group_roadmap_by_priority(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Organize roadmap items into P0/P1/P2/P3 buckets plus ordered items list."""
    grouped: Dict[str, Any] = {p: [] for p in PRIORITY_ORDER}
    for item in items:
        prio = item.get("priority", "P3")
        if prio not in grouped:
            prio = "P3"
        grouped[prio].append(item)
    grouped["items"] = list(items)
    return grouped


def _build_deterministic_summary(
    scan_metadata: Dict[str, Any],
    health_summary: Dict[str, Any],
    attack_paths: List[Dict[str, Any]],
) -> str:
    """Create a concise, factual executive summary without LLM dependency."""
    host = scan_metadata.get("hostname", "target host")
    os_name = scan_metadata.get("os_name", "Linux")
    score = health_summary["security_score"]
    risk = health_summary["risk_level"]
    failed = health_summary["failed_count"]
    total = health_summary["total_checks"]

    if total == 0:
        return "No audit findings were provided; security health score defaults to 100/100 (LOW risk)."
    if failed == 0:
        return (
            f"All {total} security checks passed on {host} ({os_name}). "
            f"Security health score is {score}/100 ({risk} risk) with no detected attack paths."
        )
    return (
        f"Host {host} ({os_name}) scored {score}/100 ({risk} risk) with "
        f"{failed} failed out of {total} checks and {len(attack_paths)} correlated attack path(s). "
        "Prioritize P0/P1 findings before exposing the host to untrusted networks."
    )


def _build_gemini_prompt(
    scan_metadata: Dict[str, Any],
    failed_findings: List[Dict[str, Any]],
    health_summary: Dict[str, Any],
    baseline_paths: List[Dict[str, Any]],
) -> str:
    """Construct a tightly grounded prompt for Gemini JSON risk analysis."""
    sanitized_meta = {
        "hostname": scan_metadata.get("hostname", "unknown"),
        "os_name": scan_metadata.get("os_name", "Linux"),
        "os_family": scan_metadata.get("os_family", "generic"),
        "kernel_version": scan_metadata.get("kernel_version", "unknown"),
    }
    compact_findings = [
        {
            "rule_id": f.get("rule_id"),
            "module": f.get("module"),
            "category": f.get("category"),
            "check_name": f.get("check_name"),
            "severity": f.get("severity"),
            "current_value": f.get("current_value"),
            "expected_value": f.get("expected_value"),
            "target_file": f.get("target_file"),
            "remediation_script": f.get("remediation_script"),
        }
        for f in failed_findings
    ]

    context = {
        "scan_metadata": sanitized_meta,
        "deterministic_health_summary": {
            "security_score": health_summary["security_score"],
            "risk_level": health_summary["risk_level"],
            "failed_count": health_summary["failed_count"],
            "total_checks": health_summary["total_checks"],
            "severity_breakdown": health_summary["severity_breakdown"],
        },
        "failed_findings": compact_findings,
        "baseline_attack_paths": [
            {"title": p["title"], "involved_rule_ids": p["involved_rule_ids"]}
            for p in baseline_paths
        ],
    }

    return (
        "You are DefenSys Module 4, a defensive Linux security risk analyst.\n"
        "Analyze ONLY the verified FAILED findings provided in JSON below.\n\n"
        "STRICT RULES:\n"
        "1. NEVER invent vulnerabilities, ports, files, services, or rule_ids not present in failed_findings.\n"
        "2. Every attack path's 'involved_rule_ids' MUST only contain exact rule_id strings from failed_findings.\n"
        "3. Every remediation_roadmap item's 'rule_id' MUST be an exact rule_id from failed_findings.\n"
        "4. Do NOT recalculate or alter the security_score (already computed deterministically).\n"
        "5. Recommend defensive remediation steps only; NEVER output exploit payloads or claim to execute scripts.\n"
        "6. Use priority levels P0 (Critical/Immediate), P1 (High/Urgent), P2 (Medium/Scheduled), P3 (Low/Hardening).\n"
        "7. Respond strictly with valid JSON matching this schema:\n"
        "{\n"
        '  "executive_summary": "string",\n'
        '  "attack_paths": [\n'
        "    {\n"
        '      "title": "string",\n'
        '      "severity": "CRITICAL|HIGH|MEDIUM|LOW",\n'
        '      "involved_rule_ids": ["RULE_ID"],\n'
        '      "chain_steps": ["step 1", "step 2"],\n'
        '      "impact": "string"\n'
        "    }\n"
        "  ],\n"
        '  "remediation_roadmap": [\n'
        "    {\n"
        '      "priority": "P0|P1|P2|P3",\n'
        '      "rule_id": "RULE_ID",\n'
        '      "title": "string",\n'
        '      "rationale": "string",\n'
        '      "recommended_steps": ["step 1", "step 2"]\n'
        "    }\n"
        "  ],\n"
        '  "risk_observations": ["string"]\n'
        "}\n\n"
        f"INPUT_DATA:\n{json.dumps(context, indent=2)}"
    )


def _strip_markdown_fences(raw_text: str) -> str:
    """Remove optional ```json ... ``` wrapping from LLM output."""
    text = raw_text.strip()
    fence_match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, flags=re.DOTALL | re.IGNORECASE)
    if fence_match:
        return fence_match.group(1).strip()
    return text


def _call_gemini_client(
    api_key: str,
    model: str,
    prompt: str,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: Any = None,
) -> str:
    """Invoke Google Gemini via the `google-genai` SDK and return raw response text."""
    if client is None:
        if not HAS_GENAI or genai is None:
            raise RuntimeError("google-genai package is not installed.")
        http_options = None
        if genai_types is not None and hasattr(genai_types, "HttpOptions"):
            try:
                # google-genai HttpOptions timeout is in milliseconds in newer versions
                http_options = genai_types.HttpOptions(timeout=int(timeout_seconds * 1000))
            except Exception:
                http_options = None
        if http_options is not None:
            try:
                client = genai.Client(api_key=api_key, http_options=http_options)
            except TypeError:
                client = genai.Client(api_key=api_key)
        else:
            client = genai.Client(api_key=api_key)

    config: Any = None
    if genai_types is not None and hasattr(genai_types, "GenerateContentConfig"):
        try:
            config = genai_types.GenerateContentConfig(
                temperature=0.1,
                response_mime_type="application/json",
            )
        except Exception:
            config = None

    kwargs: Dict[str, Any] = {"model": model, "contents": prompt}
    if config is not None:
        kwargs["config"] = config

    try:
        response = client.models.generate_content(**kwargs)
    except TypeError:
        # Compatibility fallback if a mock or older client signature rejects config
        response = client.models.generate_content(model=model, contents=prompt)

    text = getattr(response, "text", None)
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Gemini returned an empty or non-text response.")
    return text


def _validate_and_ground_ai_response(
    raw_text: str,
    failed_findings: List[Dict[str, Any]],
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """
    Parse Gemini JSON output and validate every attack path and roadmap entry
    against actual failed findings. Drops hallucinated rule_ids.
    """
    warnings: List[str] = []
    cleaned = _strip_markdown_fences(raw_text)

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        warnings.append(f"Gemini output was not valid JSON: {exc}")
        return None, warnings

    if not isinstance(parsed, dict):
        warnings.append("Gemini output JSON root must be an object.")
        return None, warnings

    valid_rule_ids: Set[str] = {str(f["rule_id"]) for f in failed_findings if f.get("rule_id")}
    finding_by_rule: Dict[str, Dict[str, Any]] = {}
    for f in failed_findings:
        finding_by_rule.setdefault(str(f["rule_id"]), f)

    exec_summary = parsed.get("executive_summary")
    if not isinstance(exec_summary, str) or not exec_summary.strip():
        warnings.append("Gemini response missing valid 'executive_summary'.")
        return None, warnings

    # Validate attack paths
    raw_paths = parsed.get("attack_paths", [])
    if not isinstance(raw_paths, list):
        warnings.append("Gemini 'attack_paths' was not a list; ignoring AI attack paths.")
        raw_paths = []

    grounded_paths: List[Dict[str, Any]] = []
    for idx, path in enumerate(raw_paths):
        if not isinstance(path, dict):
            warnings.append(f"Dropped malformed AI attack path at index {idx}.")
            continue
        involved = path.get("involved_rule_ids")
        if not isinstance(involved, list) or not involved:
            warnings.append(f"Dropped AI attack path '{path.get('title', idx)}': missing involved_rule_ids.")
            continue
        normalized_ids = [str(r).strip() for r in involved if isinstance(r, str) and r.strip()]
        unknown_ids = [r for r in normalized_ids if r not in valid_rule_ids]
        if not normalized_ids or unknown_ids:
            warnings.append(
                f"Dropped ungrounded AI attack path '{path.get('title', idx)}' citing unknown rule_id(s): {unknown_ids}"
            )
            continue

        sev = str(path.get("severity", "HIGH")).upper()
        if sev not in SEVERITY_ORDER:
            sev = "HIGH"
        steps = path.get("chain_steps")
        if not isinstance(steps, list) or not all(isinstance(s, str) for s in steps):
            steps = []

        grounded_paths.append({
            "title": str(path.get("title", "Correlated Attack Path")).strip(),
            "severity": sev,
            "involved_rule_ids": normalized_ids,
            "chain_steps": [s.strip() for s in steps if s.strip()],
            "impact": str(path.get("impact", "")).strip(),
            "source": "gemini_ai",
        })

    # Validate remediation roadmap
    raw_roadmap = parsed.get("remediation_roadmap", [])
    if not isinstance(raw_roadmap, list):
        warnings.append("Gemini 'remediation_roadmap' was not a list; using baseline roadmap.")
        raw_roadmap = []

    grounded_roadmap: List[Dict[str, Any]] = []
    covered_rule_ids: Set[str] = set()

    for idx, item in enumerate(raw_roadmap):
        if not isinstance(item, dict):
            warnings.append(f"Dropped malformed AI roadmap item at index {idx}.")
            continue
        rid = str(item.get("rule_id", "")).strip()
        if rid not in valid_rule_ids:
            warnings.append(f"Dropped ungrounded AI roadmap item citing unknown rule_id '{rid}'.")
            continue

        matched_finding = finding_by_rule[rid]
        prio = str(item.get("priority", "")).upper().strip()
        if prio not in PRIORITY_ORDER:
            prio = SEVERITY_TO_PRIORITY.get(matched_finding.get("severity", "LOW"), "P3")

        steps = item.get("recommended_steps")
        if not isinstance(steps, list) or not steps:
            steps = _default_recommended_steps(matched_finding)
        else:
            steps = [str(s).strip() for s in steps if str(s).strip()]

        grounded_roadmap.append({
            "priority": prio,
            "rule_id": rid,
            "severity": matched_finding.get("severity", "LOW"),
            "title": str(item.get("title") or matched_finding.get("check_name", rid)).strip(),
            "target_file": matched_finding.get("target_file", ""),
            "rationale": str(item.get("rationale", "")).strip(),
            "recommended_steps": steps,
            "remediation_script": matched_finding.get("remediation_script", ""),
            "source": "gemini_ai",
        })
        covered_rule_ids.add(rid)

    # Ensure every failed finding appears in the roadmap even if Gemini omitted some
    for baseline_item in build_baseline_roadmap(failed_findings):
        if baseline_item["rule_id"] not in covered_rule_ids:
            grounded_roadmap.append(baseline_item)
            covered_rule_ids.add(baseline_item["rule_id"])

    grounded_roadmap.sort(
        key=lambda x: (
            PRIORITY_ORDER.index(x["priority"]) if x["priority"] in PRIORITY_ORDER else 99,
            SEVERITY_ORDER.get(x["severity"], 99),
            x["rule_id"],
        )
    )

    raw_obs = parsed.get("risk_observations", [])
    observations = (
        [str(o).strip() for o in raw_obs if isinstance(o, str) and o.strip()]
        if isinstance(raw_obs, list)
        else []
    )

    return {
        "executive_summary": exec_summary.strip(),
        "attack_paths": grounded_paths,
        "remediation_roadmap": grounded_roadmap,
        "risk_observations": observations,
    }, warnings


def analyze_with_gemini(
    scan_metadata: Dict[str, Any],
    findings: List[Dict[str, Any]],
    health_summary: Dict[str, Any],
    *,
    api_key: Optional[str] = None,
    model: str = DEFAULT_MODEL,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: Any = None,
) -> Dict[str, Any]:
    """
    Run AI-assisted risk analysis on failed findings via Google Gemini,
    falling back gracefully to deterministic correlation and roadmaps on any issue.
    """
    failed_findings = [f for f in findings if str(f.get("status", "")).upper() == "FAILED"]
    baseline_paths = correlate_baseline_attack_paths(findings)
    baseline_roadmap = build_baseline_roadmap(findings)
    baseline_summary = _build_deterministic_summary(scan_metadata, health_summary, baseline_paths)

    if not failed_findings:
        return {
            "ai_analysis_status": "skipped_no_failures",
            "ai_status_detail": "No failed findings to analyze; deterministic healthy summary generated.",
            "executive_summary": baseline_summary,
            "attack_paths": [],
            "remediation_roadmap": [],
            "risk_observations": [],
            "validation_warnings": [],
        }

    resolved_key = _resolve_api_key(api_key)
    if client is None and not resolved_key:
        logger.warning("GEMINI_API_KEY is not set; using deterministic risk analysis fallback.")
        return {
            "ai_analysis_status": "fallback_no_api_key",
            "ai_status_detail": "GEMINI_API_KEY not configured; used deterministic attack-path and roadmap engine.",
            "executive_summary": baseline_summary,
            "attack_paths": baseline_paths,
            "remediation_roadmap": baseline_roadmap,
            "risk_observations": [],
            "validation_warnings": [],
        }

    if client is None and not HAS_GENAI:
        logger.warning("google-genai package is not installed; using deterministic fallback.")
        return {
            "ai_analysis_status": "fallback_sdk_missing",
            "ai_status_detail": "google-genai dependency not installed; used deterministic fallback.",
            "executive_summary": baseline_summary,
            "attack_paths": baseline_paths,
            "remediation_roadmap": baseline_roadmap,
            "risk_observations": [],
            "validation_warnings": [],
        }

    prompt = _build_gemini_prompt(scan_metadata, failed_findings, health_summary, baseline_paths)

    try:
        raw_text = _call_gemini_client(
            api_key=resolved_key,
            model=model,
            prompt=prompt,
            timeout_seconds=timeout_seconds,
            client=client,
        )
    except Exception as exc:
        safe_err = _sanitize_error_message(str(exc), resolved_key)
        logger.warning("Gemini API request failed (%s); using deterministic fallback.", safe_err)
        return {
            "ai_analysis_status": "fallback_api_error",
            "ai_status_detail": f"Gemini API error: {safe_err}",
            "executive_summary": baseline_summary,
            "attack_paths": baseline_paths,
            "remediation_roadmap": baseline_roadmap,
            "risk_observations": [],
            "validation_warnings": [],
        }

    grounded, warnings = _validate_and_ground_ai_response(raw_text, failed_findings)
    if grounded is None:
        logger.warning("Gemini returned malformed or invalid structured output; using deterministic fallback.")
        return {
            "ai_analysis_status": "fallback_invalid_response",
            "ai_status_detail": "Gemini response could not be validated; used deterministic fallback.",
            "executive_summary": baseline_summary,
            "attack_paths": baseline_paths,
            "remediation_roadmap": baseline_roadmap,
            "risk_observations": [],
            "validation_warnings": warnings,
        }

    final_paths = grounded["attack_paths"] if grounded["attack_paths"] else baseline_paths
    return {
        "ai_analysis_status": "completed",
        "ai_status_detail": f"Gemini AI analysis completed using model '{model}'.",
        "executive_summary": grounded["executive_summary"],
        "attack_paths": final_paths,
        "remediation_roadmap": grounded["remediation_roadmap"],
        "risk_observations": grounded["risk_observations"],
        "validation_warnings": warnings,
    }


def build_report(
    scan_metadata: Dict[str, Any],
    findings: List[Dict[str, Any]],
    *,
    api_key: Optional[str] = None,
    model: str = DEFAULT_MODEL,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: Any = None,
    initial_warnings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Assemble the complete structured DefenSys Module 4 analysis report."""
    health_summary = calculate_health_score(findings)
    ai_result = analyze_with_gemini(
        scan_metadata=scan_metadata,
        findings=findings,
        health_summary=health_summary,
        api_key=api_key,
        model=model,
        timeout_seconds=timeout_seconds,
        client=client,
    )

    all_warnings = list(initial_warnings or []) + list(ai_result.get("validation_warnings", []))

    return {
        "report_metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "module": "module_4",
            "model": model,
            "ai_analysis_status": ai_result["ai_analysis_status"],
            "ai_status_detail": ai_result["ai_status_detail"],
        },
        "scan_metadata": scan_metadata,
        "health_summary": health_summary,
        "executive_summary": ai_result["executive_summary"],
        "attack_paths": ai_result["attack_paths"],
        "remediation_roadmap": _group_roadmap_by_priority(ai_result["remediation_roadmap"]),
        "risk_observations": ai_result["risk_observations"],
        "validation_warnings": all_warnings,
    }


def write_report(report: Dict[str, Any], output_path: str = DEFAULT_REPORT_PATH) -> str:
    """Persist structured JSON report to disk."""
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    return output_path


def render_terminal_report(report: Dict[str, Any]) -> None:
    """Display an operator-friendly AI risk analysis & remediation roadmap in the terminal."""
    meta = report.get("report_metadata", {})
    scan = report.get("scan_metadata", {})
    health = report.get("health_summary", {})
    paths = report.get("attack_paths", [])
    roadmap_items = report.get("remediation_roadmap", {}).get("items", [])

    if HAS_RICH and Console is not None and Panel is not None and Table is not None:
        console = Console()
        risk = health.get("risk_level", "UNKNOWN")
        score_color = (
            "red" if risk == "CRITICAL" else
            "bright_red" if risk == "HIGH" else
            "yellow" if risk == "MODERATE" else
            "green"
        )
        summary_body = (
            f"[bold]Host:[/bold] {scan.get('hostname', 'unknown')} ({scan.get('os_name', 'Linux')})\n"
            f"[bold]Health Score:[/bold] [{score_color}]{health.get('security_score', 0)}/100 "
            f"(Grade {health.get('health_grade', '?')} — {risk} RISK)[/{score_color}]\n"
            f"[bold]Checks:[/bold] {health.get('passed_count', 0)} Passed | {health.get('failed_count', 0)} Failed\n"
            f"[bold]AI Status:[/bold] {meta.get('ai_analysis_status', 'unknown')} — {meta.get('ai_status_detail', '')}\n\n"
            f"[bold]Executive Summary:[/bold]\n{report.get('executive_summary', '')}"
        )
        console.print(Panel(summary_body, title="DefenSys Module 4 — AI Risk Analyst", border_style="cyan"))

        if paths:
            path_lines = []
            for p in paths:
                rules = ", ".join(p.get("involved_rule_ids", []))
                path_lines.append(
                    f"[bold red][{p.get('severity', 'HIGH')}][/bold red] {p.get('title')} ([cyan]{rules}[/cyan])"
                )
                for step in p.get("chain_steps", []):
                    path_lines.append(f"  -> {step}")
            console.print(Panel("\n".join(path_lines), title="Correlated Attack Paths", border_style="red"))

        if roadmap_items:
            table = Table(title="Prioritized Remediation Roadmap (Advisory Only)", show_lines=True)
            table.add_column("Priority", style="bold", width=8)
            table.add_column("Rule ID", style="cyan", width=14)
            table.add_column("Finding", width=28)
            table.add_column("Recommended Action")
            for item in roadmap_items:
                steps = "; ".join(item.get("recommended_steps", [])[:2])
                script = item.get("remediation_script")
                if script:
                    steps = f"{steps} [script: scripts/{script}]" if steps else f"Review scripts/{script}"
                table.add_row(item.get("priority", "P3"), item.get("rule_id", ""), item.get("title", ""), steps)
            console.print(table)
        return

    # Plain-text / utils.logger fallback
    if cli_logger is not None:
        cli_logger.banner("DEFENSYS MODULE 4 — AI RISK ANALYST")
    else:
        print("\n============================================================")
        print("  DEFENSYS MODULE 4 — AI RISK ANALYST")
        print("============================================================")

    print(f"Host         : {scan.get('hostname', 'unknown')} ({scan.get('os_name', 'Linux')})")
    print(
        f"Health Score : {health.get('security_score', 0)}/100 "
        f"(Grade {health.get('health_grade', '?')} — {health.get('risk_level', 'UNKNOWN')} RISK)"
    )
    print(f"AI Status    : {meta.get('ai_analysis_status', 'unknown')} ({meta.get('ai_status_detail', '')})")
    print(f"Summary      : {report.get('executive_summary', '')}")

    if paths:
        print("\n[!] ATTACK PATH ANALYSIS:")
        for p in paths:
            rules = ", ".join(p.get("involved_rule_ids", []))
            print(f"  * [{p.get('severity', 'HIGH')}] {p.get('title')} ({rules})")
            for step in p.get("chain_steps", []):
                print(f"      -> {step}")

    if roadmap_items:
        print("\n[+] PRIORITIZED REMEDIATION ROADMAP (Advisory Only):")
        for item in roadmap_items:
            steps = "; ".join(item.get("recommended_steps", [])[:2])
            print(f"  [{item.get('priority', 'P3')}] {item.get('rule_id')} — {item.get('title')}")
            if steps:
                print(f"       Steps: {steps}")
    print("------------------------------------------------------------")


def analyze_findings(
    findings_path: str = DEFAULT_FINDINGS_PATH,
    output_path: str = DEFAULT_REPORT_PATH,
    *,
    api_key: Optional[str] = None,
    model: str = DEFAULT_MODEL,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: Any = None,
    render: bool = True,
) -> Dict[str, Any]:
    """
    Load findings from `findings_path`, run Module 4 analysis, write `output_path`,
    and optionally render terminal output.
    """
    scan_metadata, findings, load_warnings = load_findings(findings_path)
    report = build_report(
        scan_metadata=scan_metadata,
        findings=findings,
        api_key=api_key,
        model=model,
        timeout_seconds=timeout_seconds,
        client=client,
        initial_warnings=load_warnings,
    )
    write_report(report, output_path=output_path)
    if render:
        render_terminal_report(report)
    return report


def run_analysis(
    payload: Optional[Dict[str, Any]] = None,
    *,
    findings_path: str = DEFAULT_FINDINGS_PATH,
    output_path: str = DEFAULT_REPORT_PATH,
    api_key: Optional[str] = None,
    model: str = DEFAULT_MODEL,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    client: Any = None,
    render: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    CLI-safe entry point for `defensys.py`.
    Accepts an in-memory payload or reads `findings_path`, handles errors gracefully,
    writes `data/report.json`, and returns the report dict (or None on input failure).
    """
    try:
        if payload is not None:
            scan_metadata, findings, load_warnings = parse_findings_payload(payload)
            report = build_report(
                scan_metadata=scan_metadata,
                findings=findings,
                api_key=api_key,
                model=model,
                timeout_seconds=timeout_seconds,
                client=client,
                initial_warnings=load_warnings,
            )
            write_report(report, output_path=output_path)
            if render:
                render_terminal_report(report)
            return report

        return analyze_findings(
            findings_path=findings_path,
            output_path=output_path,
            api_key=api_key,
            model=model,
            timeout_seconds=timeout_seconds,
            client=client,
            render=render,
        )
    except FindingsLoadError as exc:
        if cli_logger is not None:
            cli_logger.error(f"Module 4 analysis skipped: {exc}")
        else:
            logger.error("Module 4 analysis skipped: %s", exc)
        return None


# ------------------------------------------------------------------------------
# Unit & Integration Tests (mocked Gemini; safe offline & cross-platform)
# ------------------------------------------------------------------------------
class _FakeResponse:
    def __init__(self, text: str):
        self.text = text


class _FakeModels:
    def __init__(self, text: Optional[str] = None, exc: Optional[Exception] = None):
        self._text = text
        self._exc = exc
        self.calls: List[Dict[str, Any]] = []

    def generate_content(self, **kwargs: Any) -> _FakeResponse:
        self.calls.append(kwargs)
        if self._exc is not None:
            raise self._exc
        return _FakeResponse(self._text or "")


class _FakeGenAIClient:
    def __init__(self, text: Optional[str] = None, exc: Optional[Exception] = None):
        self.models = _FakeModels(text=text, exc=exc)


def _sample_insecure_payload() -> Dict[str, Any]:
    return {
        "scan_metadata": {
            "timestamp": "2026-12-05T09:00:00+00:00",
            "hostname": "kali-sec-node",
            "os_name": "Kali Linux (Simulated)",
            "os_family": "debian",
            "kernel_version": "6.8.0-kali",
        },
        "findings": [
            {
                "rule_id": "SYS_SSH_001",
                "module": "module_1",
                "category": "Authentication",
                "check_name": "SSH Root Login Enabled",
                "status": "FAILED",
                "severity": "HIGH",
                "current_value": "PermitRootLogin yes",
                "expected_value": "PermitRootLogin no",
                "target_file": "/etc/ssh/sshd_config",
                "remediation_script": "remediate_ssh.sh",
            },
            {
                "rule_id": "SYS_SSH_002",
                "module": "module_1",
                "category": "Authentication",
                "check_name": "SSH Password Authentication Enabled",
                "status": "FAILED",
                "severity": "HIGH",
                "current_value": "PasswordAuthentication yes",
                "expected_value": "PasswordAuthentication no",
                "target_file": "/etc/ssh/sshd_config",
                "remediation_script": "remediate_ssh.sh",
            },
            {
                "rule_id": "SYS_PERM_001",
                "module": "module_1",
                "category": "File Permissions",
                "check_name": "Insecure /etc/shadow Permissions",
                "status": "FAILED",
                "severity": "CRITICAL",
                "current_value": "/etc/shadow mode=0o666",
                "expected_value": "/etc/shadow mode <= 0o640",
                "target_file": "/etc/shadow",
                "remediation_script": "",
            },
            {
                "rule_id": "SYS_SUID_001",
                "module": "module_1",
                "category": "Privilege Escalation",
                "check_name": "Suspicious SUID/SGID Binaries Present",
                "status": "FAILED",
                "severity": "HIGH",
                "current_value": "1 suspicious SUID/SGID binary(ies): /usr/bin/nmap",
                "expected_value": "No unexpected interpreter/shell/network tools with SUID/SGID bits",
                "target_file": "suid_sgid_scan",
                "remediation_script": "",
            },
            {
                "rule_id": "NET_FW_001",
                "module": "module_2",
                "category": "Network Exposure",
                "check_name": "Unrestricted Exposed Service",
                "status": "FAILED",
                "severity": "CRITICAL",
                "current_value": "Port 22 listening on 0.0.0.0 (Firewall Inactive - ufw)",
                "expected_value": "Firewall Active with restricted inbound ports",
                "target_file": "active_firewall",
                "remediation_script": "remediate_firewall.sh",
            },
            {
                "rule_id": "NET_FW_002",
                "module": "module_2",
                "category": "Network Exposure",
                "check_name": "Exposed Database / Cache Service (MySQL/MariaDB)",
                "status": "FAILED",
                "severity": "HIGH",
                "current_value": "MySQL/MariaDB (Port 3306/tcp) listening on wildcard 0.0.0.0 (mysqld)",
                "expected_value": "MySQL/MariaDB bound strictly to 127.0.0.1 or restricted via firewall policy",
                "target_file": "active_firewall",
                "remediation_script": "remediate_firewall.sh",
            },
            {
                "rule_id": "SYS_PERM_002",
                "module": "module_1",
                "category": "File Permissions",
                "check_name": "Secure /etc/passwd Permissions",
                "status": "PASSED",
                "severity": "INFO",
                "current_value": "/etc/passwd mode=0o644 uid=0 gid=0",
                "expected_value": "/etc/passwd mode <= 0o644, owner uid=0",
                "target_file": "/etc/passwd",
                "remediation_script": "",
            },
        ],
    }


class TestModule4AIAnalyst(unittest.TestCase):
    """Automated unit tests for Module 4 AI Risk Analyst."""

    def test_deterministic_health_score_calculation(self):
        payload = _sample_insecure_payload()
        health = calculate_health_score(payload["findings"])
        # 2 CRITICAL (-50) + 4 HIGH (-60) = -110 -> clamped at 0
        self.assertEqual(health["security_score"], 0)
        self.assertEqual(health["risk_level"], "CRITICAL")
        self.assertEqual(health["health_grade"], "F")
        self.assertEqual(health["passed_count"], 1)
        self.assertEqual(health["failed_count"], 6)

        moderate = calculate_health_score([
            {"rule_id": "R1", "status": "FAILED", "severity": "HIGH", "module": "module_1"},
            {"rule_id": "R2", "status": "PASSED", "severity": "INFO", "module": "module_2"},
        ])
        self.assertEqual(moderate["security_score"], 85)
        self.assertEqual(moderate["risk_level"], "MODERATE")
        self.assertEqual(moderate["health_grade"], "B")

    def test_empty_findings(self):
        health = calculate_health_score([])
        self.assertEqual(health["security_score"], 100)
        self.assertEqual(health["risk_level"], "LOW")
        self.assertEqual(health["failed_count"], 0)

        report = build_report({"hostname": "clean-node"}, [])
        self.assertEqual(report["report_metadata"]["ai_analysis_status"], "skipped_no_failures")
        self.assertEqual(report["attack_paths"], [])
        self.assertEqual(report["remediation_roadmap"]["items"], [])

    def test_valid_and_invalid_findings_json(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            valid_path = os.path.join(tmp, "valid.json")
            with open(valid_path, "w", encoding="utf-8") as handle:
                json.dump(_sample_insecure_payload(), handle)
            meta, findings, warnings = load_findings(valid_path)
            self.assertEqual(meta["hostname"], "kali-sec-node")
            self.assertEqual(len(findings), 7)
            self.assertEqual(warnings, [])

            bad_json_path = os.path.join(tmp, "bad.json")
            with open(bad_json_path, "w", encoding="utf-8") as handle:
                handle.write("{not valid json")
            with self.assertRaises(FindingsLoadError):
                load_findings(bad_json_path)

            wrong_shape_path = os.path.join(tmp, "wrong_shape.json")
            with open(wrong_shape_path, "w", encoding="utf-8") as handle:
                json.dump({"scan_metadata": {}}, handle)
            with self.assertRaises(FindingsLoadError):
                load_findings(wrong_shape_path)

            missing_path = os.path.join(tmp, "missing.json")
            with self.assertRaises(FindingsLoadError):
                load_findings(missing_path)
            self.assertIsNone(run_analysis(findings_path=missing_path, render=False))

    def test_missing_api_key_fallback(self):
        payload = _sample_insecure_payload()
        prev = os.environ.pop("GEMINI_API_KEY", None)
        try:
            report = build_report(payload["scan_metadata"], payload["findings"], api_key="")
        finally:
            if prev is not None:
                os.environ["GEMINI_API_KEY"] = prev

        self.assertEqual(report["report_metadata"]["ai_analysis_status"], "fallback_no_api_key")
        self.assertGreaterEqual(len(report["attack_paths"]), 3)
        self.assertEqual(report["remediation_roadmap"]["P0"][0]["priority"], "P0")

    def test_gemini_mocked_response_and_grounding(self):
        payload = _sample_insecure_payload()
        mocked_json = json.dumps({
            "executive_summary": "Host faces immediate remote root and database exposure.",
            "attack_paths": [
                {
                    "title": "Firewall Bypass to Root SSH",
                    "severity": "CRITICAL",
                    "involved_rule_ids": ["NET_FW_001", "SYS_SSH_001"],
                    "chain_steps": ["Firewall inactive", "Root SSH allowed"],
                    "impact": "Full root compromise",
                },
                {
                    "title": "Hallucinated Redis Exploit",
                    "severity": "CRITICAL",
                    "involved_rule_ids": ["FAKE_RULE_999"],
                    "chain_steps": ["Invented service"],
                    "impact": "Should be stripped",
                },
            ],
            "remediation_roadmap": [
                {
                    "priority": "P0",
                    "rule_id": "NET_FW_001",
                    "title": "Enable Host Firewall",
                    "rationale": "Block unsolicited inbound traffic.",
                    "recommended_steps": ["Enable ufw with default deny incoming."],
                },
                {
                    "priority": "P0",
                    "rule_id": "FAKE_RULE_999",
                    "title": "Hallucinated Fix",
                    "rationale": "Should be dropped.",
                    "recommended_steps": ["Drop me"],
                },
            ],
            "risk_observations": ["Multiple critical exposures combine across network and auth layers."],
        })
        fake_client = _FakeGenAIClient(text=mocked_json)
        report = build_report(
            payload["scan_metadata"],
            payload["findings"],
            api_key="test-key-not-real",
            client=fake_client,
        )
        self.assertEqual(report["report_metadata"]["ai_analysis_status"], "completed")
        self.assertEqual(report["health_summary"]["security_score"], 0)
        # Hallucinated attack path and roadmap item must be dropped
        self.assertEqual(len(report["attack_paths"]), 1)
        self.assertEqual(report["attack_paths"][0]["title"], "Firewall Bypass to Root SSH")
        roadmap_rule_ids = {item["rule_id"] for item in report["remediation_roadmap"]["items"]}
        self.assertNotIn("FAKE_RULE_999", roadmap_rule_ids)
        # Missing failed findings are supplemented from baseline roadmap
        self.assertIn("SYS_PERM_001", roadmap_rule_ids)
        self.assertTrue(len(report["validation_warnings"]) >= 2)

    def test_api_failure_timeout_and_malformed_response(self):
        payload = _sample_insecure_payload()

        timeout_client = _FakeGenAIClient(exc=TimeoutError("Request timed out for key AIzaSySecret123456789"))
        report_timeout = build_report(
            payload["scan_metadata"],
            payload["findings"],
            api_key="AIzaSySecret123456789",
            client=timeout_client,
        )
        self.assertEqual(report_timeout["report_metadata"]["ai_analysis_status"], "fallback_api_error")
        self.assertNotIn("AIzaSySecret123456789", json.dumps(report_timeout))
        self.assertGreater(len(report_timeout["attack_paths"]), 0)

        malformed_client = _FakeGenAIClient(text="Sorry, I cannot comply as JSON.")
        report_malformed = build_report(
            payload["scan_metadata"],
            payload["findings"],
            api_key="test-key",
            client=malformed_client,
        )
        self.assertEqual(report_malformed["report_metadata"]["ai_analysis_status"], "fallback_invalid_response")
        self.assertGreater(len(report_malformed["remediation_roadmap"]["items"]), 0)

    def test_report_generation_to_disk(self):
        import tempfile

        payload = _sample_insecure_payload()
        with tempfile.TemporaryDirectory() as tmp:
            in_path = os.path.join(tmp, "findings.json")
            out_path = os.path.join(tmp, "report.json")
            with open(in_path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)

            report = analyze_findings(
                findings_path=in_path,
                output_path=out_path,
                api_key="",
                render=False,
            )
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
            self.assertEqual(saved["health_summary"]["security_score"], report["health_summary"]["security_score"])
            self.assertIn("P0", saved["remediation_roadmap"])
            self.assertIn("P1", saved["remediation_roadmap"])


def run_tests() -> bool:
    """Execute Module 4 unit tests."""
    suite = unittest.TestLoader().loadTestsFromTestCase(TestModule4AIAnalyst)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return result.wasSuccessful()


def main() -> None:
    parser = argparse.ArgumentParser(description="DefenSys Module 4 — AI Integration & Risk Analyst")
    parser.add_argument("--input", type=str, default=DEFAULT_FINDINGS_PATH, help="Path to findings JSON")
    parser.add_argument("--output", type=str, default=DEFAULT_REPORT_PATH, help="Path to write report JSON")
    parser.add_argument("--model", type=str, default=DEFAULT_MODEL, help="Gemini model name")
    parser.add_argument("--json", action="store_true", help="Print report JSON to stdout")
    parser.add_argument("--test", action="store_true", help="Run built-in unit test suite")
    args = parser.parse_args()

    if args.test:
        print("[*] Running Module 4 AI Risk Analyst Test Suite...")
        ok = run_tests()
        sys.exit(0 if ok else 1)

    try:
        report = analyze_findings(
            findings_path=args.input,
            output_path=args.output,
            model=args.model,
            render=not args.json,
        )
    except FindingsLoadError as exc:
        logger.error("%s", exc)
        sys.exit(1)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"[+] Report written to {args.output}")


if __name__ == "__main__":
    main()
