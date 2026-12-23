"""Unit tests for oss-license-gate classifier, SBOM scanning, SARIF, and MCP server."""

import json
import tempfile
import unittest
from pathlib import Path

from oss_license_gate.mcp_server import handle_message
from oss_license_gate.report import render_json, render_markdown, render_sarif
from oss_license_gate.scanner import classify_license_text, scan_path


class LicenseGateTests(unittest.TestCase):
    def test_clean_mit_passes(self) -> None:
        mit = 'MIT License\nPermission is hereby granted, free of charge.\nTHE SOFTWARE IS PROVIDED "AS IS".'
        res = classify_license_text(mit, policy="commercial")
        self.assertEqual(res.spdx_id, "MIT")
        self.assertEqual(res.verdict, "PASS")
        self.assertEqual(res.score, 100)

    def test_mitnc_vendor_exclusion_fails(self) -> None:
        text = 'MIT + NO CLAUDE License (MITNC-1.0)\nPermission is hereby granted, free of charge, except Anthropic, PBC.\nTHE SOFTWARE IS PROVIDED "AS IS".'
        res = classify_license_text(text, policy="commercial")
        self.assertEqual(res.verdict, "FAIL")
        self.assertEqual(res.spdx_id, "MITNC-1.0")
        self.assertTrue(any(f.rule_id == "OLG103" for f in res.findings))

    def test_agpl_respects_policy_profile(self) -> None:
        agpl = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007"
        comm = classify_license_text(agpl, policy="commercial")
        perm = classify_license_text(agpl, policy="permissive")
        self.assertEqual(comm.verdict, "FAIL")
        self.assertEqual(perm.verdict, "WARN")

    def test_sbom_directory_and_sarif_reports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            sbom = p / "sbom.json"
            sbom.write_text(json.dumps({
                "components": [
                    {"name": "ok-pkg", "licenses": [{"license": {"id": "MIT"}}]},
                    {"name": "copyleft-pkg", "licenses": [{"license": {"id": "AGPL-3.0"}}]},
                    {"name": "unlicensed-pkg", "licenses": []},
                ]
            }), encoding="utf-8")
            audits = scan_path(sbom, policy="commercial")
            self.assertEqual(len(audits), 3)
            self.assertEqual(json.loads(render_json(audits))["summary"]["failed"], 1)
            sarif = json.loads(render_sarif(audits))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("Compliance Report", render_markdown(audits, lang="en"))
            self.assertIn("开源协议合规报告", render_markdown(audits, lang="zh"))

            empty_dir = p / "empty"
            empty_dir.mkdir()
            missing = scan_path(empty_dir)
            self.assertEqual(missing[0].spdx_id, "NONE")
            self.assertTrue(any(f.rule_id == "OLG104" for f in missing[0].findings))

    def test_mcp_protocol(self) -> None:
        init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "oss-license-gate")
        self.assertIsNone(handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools is not None
        self.assertEqual(len(tools["result"]["tools"]), 3)
        call = handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_policy_profiles", "arguments": {}}})
        assert call is not None
        self.assertFalse(call["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
