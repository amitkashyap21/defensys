#!/usr/bin/env python3
"""
Focused unit and CLI integration tests for DefenSys Module 4 (AI Risk Analyst).
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

# Ensure project root is on sys.path when invoked directly
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import defensys
from modules import module4_analyst


class FakeResponse:
    def __init__(self, text: str):
        self.text = text


class FakeModels:
    def __init__(self, text: str = "", exc: Exception | None = None):
        self._text = text
        self._exc = exc
        self.calls = []

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        if self._exc is not None:
            raise self._exc
        return FakeResponse(self._text)


class FakeClient:
    def __init__(self, text: str = "", exc: Exception | None = None):
        self.models = FakeModels(text=text, exc=exc)


def sample_findings():
    return [
        {
            "rule_id": "NET_FW_001",
            "module": "module_2",
            "category": "Network Exposure",
            "check_name": "Unrestricted Exposed Service",
            "status": "FAILED",
            "severity": "CRITICAL",
            "current_value": "Firewall inactive (ufw)",
            "expected_value": "Firewall active",
            "target_file": "active_firewall",
            "remediation_script": "remediate_firewall.sh",
        },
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
            "rule_id": "SYS_SSH_003",
            "module": "module_1",
            "category": "Authentication",
            "check_name": "SSH Public Key Authentication Disabled",
            "status": "FAILED",
            "severity": "MEDIUM",
            "current_value": "PubkeyAuthentication no",
            "expected_value": "PubkeyAuthentication yes",
            "target_file": "/etc/ssh/sshd_config",
            "remediation_script": "remediate_ssh.sh",
        },
        {
            "rule_id": "SYS_LOW_001",
            "module": "module_1",
            "category": "General",
            "check_name": "Minor Banner Notice",
            "status": "FAILED",
            "severity": "LOW",
            "current_value": "Banner unset",
            "expected_value": "Banner configured",
            "target_file": "/etc/issue.net",
            "remediation_script": "",
        },
        {
            "rule_id": "SYS_PERM_002",
            "module": "module_1",
            "category": "File Permissions",
            "check_name": "Secure /etc/passwd Permissions",
            "status": "PASSED",
            "severity": "INFO",
            "current_value": "/etc/passwd mode=0o644",
            "expected_value": "/etc/passwd mode<=0o644",
            "target_file": "/etc/passwd",
            "remediation_script": "",
        },
    ]


class TestModule4Comprehensive(unittest.TestCase):
    def test_health_score_calculation(self):
        # 100 - 25 (CRITICAL) - 15 (HIGH) - 8 (MEDIUM) - 3 (LOW) = 49
        health = module4_analyst.calculate_health_score(sample_findings())
        self.assertEqual(health["security_score"], 49)
        self.assertEqual(health["risk_level"], "HIGH")
        self.assertEqual(health["health_grade"], "D")
        self.assertEqual(health["total_checks"], 5)
        self.assertEqual(health["passed_count"], 1)
        self.assertEqual(health["failed_count"], 4)
        self.assertEqual(health["severity_breakdown"]["CRITICAL"], 1)
        self.assertEqual(health["severity_breakdown"]["HIGH"], 1)
        self.assertEqual(health["severity_breakdown"]["MEDIUM"], 1)
        self.assertEqual(health["severity_breakdown"]["LOW"], 1)

    def test_health_score_clamped_at_zero(self):
        many_criticals = [
            {"rule_id": f"C_{i}", "status": "FAILED", "severity": "CRITICAL", "module": "module_1"}
            for i in range(6)
        ]
        health = module4_analyst.calculate_health_score(many_criticals)
        self.assertEqual(health["security_score"], 0)
        self.assertEqual(health["risk_level"], "CRITICAL")
        self.assertEqual(health["health_grade"], "F")

    def test_empty_and_all_passed_findings(self):
        empty_report = module4_analyst.build_report({"hostname": "empty"}, [])
        self.assertEqual(empty_report["health_summary"]["security_score"], 100)
        self.assertEqual(empty_report["report_metadata"]["ai_analysis_status"], "skipped_no_failures")
        self.assertEqual(empty_report["attack_paths"], [])
        self.assertEqual(empty_report["remediation_roadmap"]["items"], [])

        passed_only = [f for f in sample_findings() if f["status"] == "PASSED"]
        passed_report = module4_analyst.build_report({"hostname": "hardened"}, passed_only)
        self.assertEqual(passed_report["health_summary"]["security_score"], 100)
        self.assertEqual(passed_report["health_summary"]["passed_count"], 1)
        self.assertEqual(passed_report["health_summary"]["failed_count"], 0)
        self.assertEqual(passed_report["report_metadata"]["ai_analysis_status"], "skipped_no_failures")

    def test_valid_and_invalid_findings_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Valid with one corrupt item inside findings list
            partial_path = os.path.join(tmp, "partial.json")
            with open(partial_path, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "scan_metadata": {"hostname": "test-node"},
                        "findings": [sample_findings()[0], "not-a-dict", {"status": "FAILED"}],
                    },
                    handle,
                )
            meta, items, warnings = module4_analyst.load_findings(partial_path)
            self.assertEqual(meta["hostname"], "test-node")
            self.assertEqual(len(items), 1)
            self.assertEqual(len(warnings), 2)

            # Empty file
            empty_path = os.path.join(tmp, "empty.json")
            with open(empty_path, "w", encoding="utf-8") as handle:
                handle.write("")
            with self.assertRaises(module4_analyst.FindingsLoadError):
                module4_analyst.load_findings(empty_path)

            # Non-dict JSON root
            list_path = os.path.join(tmp, "list.json")
            with open(list_path, "w", encoding="utf-8") as handle:
                json.dump([], handle)
            with self.assertRaises(module4_analyst.FindingsLoadError):
                module4_analyst.load_findings(list_path)

    def test_gemini_mocked_response_with_markdown_fences(self):
        fenced_json = (
            "```json\n"
            + json.dumps({
                "executive_summary": "Immediate remediation needed for firewall and root SSH.",
                "attack_paths": [
                    {
                        "title": "Exposed Root SSH Entry",
                        "severity": "CRITICAL",
                        "involved_rule_ids": ["NET_FW_001", "SYS_SSH_001"],
                        "chain_steps": ["No firewall filtering port 22", "Root SSH login permitted"],
                        "impact": "Direct remote root takeover.",
                    }
                ],
                "remediation_roadmap": [
                    {
                        "priority": "P0",
                        "rule_id": "NET_FW_001",
                        "title": "Enable Host Firewall",
                        "rationale": "Blocks untrusted inbound access.",
                        "recommended_steps": ["Activate ufw or firewalld with default deny."],
                    },
                    {
                        "priority": "P1",
                        "rule_id": "SYS_SSH_001",
                        "title": "Disable Root SSH Login",
                        "rationale": "Prevents direct root authentication.",
                        "recommended_steps": ["Set PermitRootLogin no."],
                    },
                ],
                "risk_observations": ["Combined network and SSH exposures escalate risk."],
            })
            + "\n```"
        )
        client = FakeClient(text=fenced_json)
        report = module4_analyst.build_report(
            {"hostname": "node-1"},
            sample_findings(),
            api_key="fake-key",
            client=client,
        )
        self.assertEqual(report["report_metadata"]["ai_analysis_status"], "completed")
        self.assertEqual(report["health_summary"]["security_score"], 49)
        self.assertEqual(len(client.models.calls), 1)
        self.assertEqual(report["attack_paths"][0]["source"], "gemini_ai")
        # All 4 failed findings must be present in roadmap (2 from AI + 2 supplemented from baseline)
        self.assertEqual(len(report["remediation_roadmap"]["items"]), 4)
        self.assertEqual(report["remediation_roadmap"]["P0"][0]["rule_id"], "NET_FW_001")
        self.assertEqual(report["remediation_roadmap"]["P1"][0]["rule_id"], "SYS_SSH_001")
        self.assertEqual(report["remediation_roadmap"]["P2"][0]["rule_id"], "SYS_SSH_003")
        self.assertEqual(report["remediation_roadmap"]["P3"][0]["rule_id"], "SYS_LOW_001")

    def test_missing_api_key_uses_deterministic_fallback(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            report = module4_analyst.build_report({"hostname": "node-1"}, sample_findings())
        self.assertEqual(report["report_metadata"]["ai_analysis_status"], "fallback_no_api_key")
        self.assertEqual(report["health_summary"]["security_score"], 49)
        self.assertTrue(any(p["involved_rule_ids"] == ["NET_FW_001", "SYS_SSH_001"] for p in report["attack_paths"]))
        self.assertEqual(len(report["remediation_roadmap"]["items"]), 4)

    def test_api_failure_timeout_and_malformed_responses(self):
        err_client = FakeClient(exc=RuntimeError("503 Service Unavailable"))
        err_report = module4_analyst.build_report(
            {"hostname": "node-1"}, sample_findings(), api_key="secret-k", client=err_client
        )
        self.assertEqual(err_report["report_metadata"]["ai_analysis_status"], "fallback_api_error")
        self.assertNotIn("secret-k", json.dumps(err_report))

        timeout_client = FakeClient(exc=TimeoutError("deadline exceeded"))
        to_report = module4_analyst.build_report(
            {"hostname": "node-1"}, sample_findings(), api_key="secret-k", client=timeout_client
        )
        self.assertEqual(to_report["report_metadata"]["ai_analysis_status"], "fallback_api_error")

        empty_client = FakeClient(text="   ")
        empty_report = module4_analyst.build_report(
            {"hostname": "node-1"}, sample_findings(), api_key="secret-k", client=empty_client
        )
        self.assertEqual(empty_report["report_metadata"]["ai_analysis_status"], "fallback_api_error")

        bad_schema_client = FakeClient(text='{"attack_paths": []}')  # missing executive_summary
        bad_report = module4_analyst.build_report(
            {"hostname": "node-1"}, sample_findings(), api_key="secret-k", client=bad_schema_client
        )
        self.assertEqual(bad_report["report_metadata"]["ai_analysis_status"], "fallback_invalid_response")

    def test_attack_path_and_remediation_prioritization_order(self):
        paths = module4_analyst.correlate_baseline_attack_paths(sample_findings())
        self.assertTrue(any("NET_FW_001" in p["involved_rule_ids"] for p in paths))

        roadmap = module4_analyst.build_baseline_roadmap(sample_findings())
        priorities = [item["priority"] for item in roadmap]
        self.assertEqual(priorities, ["P0", "P1", "P2", "P3"])

    def test_report_generation_never_executes_remediation(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_path = os.path.join(tmp, "findings.json")
            out_path = os.path.join(tmp, "report.json")
            with open(in_path, "w", encoding="utf-8") as handle:
                json.dump({"scan_metadata": {"hostname": "n1"}, "findings": sample_findings()}, handle)

            with mock.patch("subprocess.run") as mock_subproc:
                report = module4_analyst.analyze_findings(
                    findings_path=in_path, output_path=out_path, api_key="", render=False
                )
                mock_subproc.assert_not_called()
            self.assertTrue(os.path.isfile(out_path))
            self.assertEqual(report["report_metadata"]["module"], "module_4")

    def test_cli_integration_audit_and_analyze_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data")
            findings_path = os.path.join(data_dir, "findings.json")
            history_path = os.path.join(data_dir, "scan_history.json")
            report_path = os.path.join(data_dir, "report.json")

            with mock.patch.object(defensys, "DATA_DIR", data_dir), \
                 mock.patch.object(defensys, "FINDINGS_FILE", findings_path), \
                 mock.patch.object(defensys, "HISTORY_FILE", history_path), \
                 mock.patch.object(defensys, "REPORT_FILE", report_path), \
                 mock.patch.dict(os.environ, {"GEMINI_API_KEY": ""}, clear=False):
                payload = defensys.run_full_audit(mock_insecure=True)

            self.assertTrue(os.path.isfile(findings_path))
            self.assertTrue(os.path.isfile(history_path))
            self.assertTrue(os.path.isfile(report_path))
            self.assertGreater(len(payload["findings"]), 0)

            with open(report_path, "r", encoding="utf-8") as handle:
                saved_report = json.load(handle)
            self.assertEqual(saved_report["report_metadata"]["module"], "module_4")
            self.assertEqual(
                saved_report["health_summary"]["failed_count"],
                sum(1 for f in payload["findings"] if f["status"] == "FAILED"),
            )

    def test_cli_subprocess_analyze_missing_findings_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "defensys.py"), "--analyze"],
                cwd=tmp,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Findings file not found", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
