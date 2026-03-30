"""Tests for reports/poc_generator.py — PoC generation."""
import shutil
import tempfile
import unittest
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from reports.poc_generator import PoCGenerator, PoC


class TestPoCGeneration(unittest.TestCase):
    def setUp(self):
        self.gen = PoCGenerator()

    def test_ssrf_poc(self):
        f = {"type": "ssrf_aws_metadata", "url": "https://target.com?url=http://169.254.169.254/",
             "severity": "critical", "evidence": "ami-id found"}
        poc = self.gen.generate(f)
        self.assertIsNotNone(poc)
        self.assertEqual(poc.severity, "critical")
        self.assertIn("SSRF", poc.title)
        self.assertTrue(len(poc.steps) >= 2)
        self.assertTrue(len(poc.curl_commands) >= 1)
        self.assertIn("169.254", poc.remediation)

    def test_ssti_poc(self):
        f = {"type": "ssti", "url": "https://target.com?q={{7*1111}}", "payload": "{{7*1111}}"}
        poc = self.gen.generate(f)
        self.assertIn("SSTI", poc.title)
        self.assertEqual(poc.severity, "critical")

    def test_xss_poc(self):
        f = {"type": "xss_reflected", "url": "https://target.com?q=<script>",
             "severity": "high", "payload": "<script>alert(1)</script>"}
        poc = self.gen.generate(f)
        self.assertIn("XSS", poc.title)

    def test_idor_poc(self):
        f = {"type": "idor_object_level", "url": "https://target.com/api/users/2",
             "severity": "high", "payload": "1 → 2",
             "params": {"original_url": "https://target.com/api/users/1"}}
        poc = self.gen.generate(f)
        self.assertIn("IDOR", poc.title)

    def test_cors_poc(self):
        f = {"type": "cors_misconfiguration", "url": "https://target.com",
             "severity": "medium", "evidence": "ACAO: https://evil.com"}
        poc = self.gen.generate(f)
        self.assertIn("CORS", poc.title)

    def test_redirect_poc(self):
        f = {"type": "open_redirect", "url": "https://target.com?redirect=https://evil.com",
             "param": "redirect", "evidence": "Location: https://evil.com"}
        poc = self.gen.generate(f)
        self.assertIn("Redirect", poc.title)

    def test_graphql_poc(self):
        f = {"type": "graphql_introspection", "url": "https://target.com/graphql",
             "params": {"types_count": 42, "mutations_count": 15}}
        poc = self.gen.generate(f)
        self.assertIn("GraphQL", poc.title)

    def test_race_poc(self):
        f = {"type": "race_condition", "url": "https://target.com/checkout",
             "params": {"concurrency": 5, "unique_responses": 3}}
        poc = self.gen.generate(f)
        self.assertIn("Race", poc.title)

    def test_sqli_poc(self):
        f = {"type": "sqli", "url": "https://target.com?id=1'", "severity": "critical"}
        poc = self.gen.generate(f)
        self.assertIn("SQL", poc.title)
        self.assertEqual(poc.severity, "critical")

    def test_nuclei_poc(self):
        f = {"type": "nuclei", "template": "cve-2021-1234", "name": "CVE-2021-1234",
             "url": "https://target.com", "severity": "high"}
        poc = self.gen.generate(f)
        self.assertIn("Nuclei", poc.title)

    def test_unknown_type_generic(self):
        f = {"type": "something_new", "url": "https://target.com", "severity": "low"}
        poc = self.gen.generate(f)
        self.assertIsNotNone(poc)
        self.assertIn("manual verification", poc.notes)

    def test_generate_all(self):
        findings = {
            "critical": [{"type": "ssrf_aws_metadata", "url": "https://t.com", "severity": "critical", "evidence": "x"}],
            "high": [{"type": "xss_reflected", "url": "https://t.com", "severity": "high", "payload": "x"}],
            "medium": [], "low": [], "info": [],
        }
        pocs = self.gen.generate_all(findings)
        self.assertEqual(len(pocs), 2)


class TestPoCMarkdown(unittest.TestCase):
    def test_to_markdown(self):
        poc = PoC(
            title="Test Vuln", severity="high", vulnerability_type="XSS",
            target_url="https://test.com", summary="A vulnerability.",
            steps=["Step 1", "Step 2"], curl_commands=["curl https://test.com"],
            expected_result="No XSS", actual_result="XSS executed",
            impact="Session hijacking", remediation="Encode output",
            references=["https://owasp.org"],
        )
        md = poc.to_markdown()
        self.assertIn("## HIGH: Test Vuln", md)
        self.assertIn("Step 1", md)
        self.assertIn("curl https://test.com", md)
        self.assertIn("Session hijacking", md)

    def test_to_dict(self):
        poc = PoC(
            title="T", severity="low", vulnerability_type="info",
            target_url="u", summary="s", steps=[], curl_commands=[],
            expected_result="e", actual_result="a", impact="i", remediation="r",
            references=[],
        )
        d = poc.to_dict()
        self.assertEqual(d["title"], "T")
        self.assertEqual(d["severity"], "low")


class TestPoCExport(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.gen = PoCGenerator()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_export_individual(self):
        pocs = [
            PoC(title="SSRF", severity="critical", vulnerability_type="SSRF",
                target_url="https://t.com", summary="s", steps=["s1"],
                curl_commands=["curl x"], expected_result="e", actual_result="a",
                impact="i", remediation="r", references=[]),
            PoC(title="XSS", severity="high", vulnerability_type="XSS",
                target_url="https://t.com", summary="s", steps=["s1"],
                curl_commands=["curl y"], expected_result="e", actual_result="a",
                impact="i", remediation="r", references=[]),
        ]
        files = self.gen.export_individual_pocs(pocs, str(self.tmpdir))
        # Should create index + 2 PoC files
        self.assertEqual(len(files), 3)
        # Check index exists
        index = self.tmpdir / "pocs" / "00_INDEX.md"
        self.assertTrue(index.exists())
        content = index.read_text()
        self.assertIn("SSRF", content)
        self.assertIn("XSS", content)

    def test_export_empty(self):
        files = self.gen.export_individual_pocs([], str(self.tmpdir))
        self.assertEqual(len(files), 0)


if __name__ == "__main__":
    unittest.main()
