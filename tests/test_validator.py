"""Tests for core/validator.py + validator_omega.py — Finding validation."""
import asyncio
import unittest

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.validator import FindingValidator, ValidationResult
from core.validator_omega import FourGateValidator, OmegaDualValidator


class TestValidationResult(unittest.TestCase):
    def test_to_dict(self):
        vr = ValidationResult(
            finding={"type": "ssrf"}, status="confirmed",
            confidence=0.95, reason="AWS metadata found"
        )
        d = vr.to_dict()
        self.assertEqual(d["status"], "confirmed")
        self.assertEqual(d["confidence"], 0.95)


class TestFindingValidator(unittest.TestCase):
    def setUp(self):
        self.fv = FindingValidator(max_concurrent=2, retest_timeout=5)

    def test_validate_nuclei_critical(self):
        async def _test():
            f = {"type": "nuclei", "template": "cve-2021-1234", "severity": "critical"}
            result = await self.fv._validate_one(f)
            self.assertEqual(result.status, "confirmed")
            self.assertGreaterEqual(result.confidence, 0.9)
        asyncio.get_event_loop().run_until_complete(_test())

    def test_validate_nuclei_no_template(self):
        async def _test():
            f = {"type": "nuclei", "template": "", "severity": "info"}
            result = await self.fv._validate_one(f)
            self.assertEqual(result.status, "unverified")
        asyncio.get_event_loop().run_until_complete(_test())

    def test_validate_xss_dalfox(self):
        async def _test():
            f = {"type": "xss_reflected_dalfox", "tool": "dalfox", "payload": "<script>"}
            result = await self.fv._validate_one(f)
            self.assertEqual(result.status, "confirmed")
        asyncio.get_event_loop().run_until_complete(_test())

    def test_validate_secret_placeholder(self):
        f = {"type": "js_secrets", "evidence": "api_key=CHANGEME_placeholder"}
        result = self.fv._validate_secret(f)
        self.assertEqual(result.status, "rejected")

    def test_validate_secret_real(self):
        f = {"type": "secret_exposure", "evidence": "AKIAIOSFODNN7REALKEY_secret_data_here_production"}
        result = self.fv._validate_secret(f)
        self.assertEqual(result.status, "likely")

    def test_validate_sqli_nuclei(self):
        async def _test():
            f = {"type": "sqli", "tool": "nuclei"}
            result = await self.fv._validate_one(f)
            self.assertEqual(result.status, "confirmed")
        asyncio.get_event_loop().run_until_complete(_test())

    def test_validate_unknown_with_evidence(self):
        async def _test():
            f = {"type": "custom_vuln", "evidence": "some proof data here"}
            result = await self.fv._validate_one(f)
            self.assertEqual(result.status, "likely")
        asyncio.get_event_loop().run_until_complete(_test())

    def test_validate_unknown_no_evidence(self):
        async def _test():
            f = {"type": "custom_vuln"}
            result = await self.fv._validate_one(f)
            self.assertEqual(result.status, "unverified")
        asyncio.get_event_loop().run_until_complete(_test())

    def test_validate_all_filters_rejected(self):
        async def _test():
            findings = {
                "critical": [],
                "high": [
                    {"type": "js_secrets", "evidence": "placeholder_test_key"},
                    {"type": "xss_reflected_dalfox", "tool": "dalfox", "payload": "<script>"},
                ],
                "medium": [], "low": [], "info": [],
            }
            result = await self.fv.validate_all(findings)
            # placeholder secret should be rejected, dalfox xss should pass
            self.assertEqual(len(result["high"]), 1)
            self.assertEqual(result["high"][0]["type"], "xss_reflected_dalfox")
        asyncio.get_event_loop().run_until_complete(_test())

    def test_summary_line(self):
        self.assertIn("Validated", self.fv.summary_line())


class TestFourGateValidator(unittest.TestCase):
    def setUp(self):
        self.gate = FourGateValidator(target_domain="example.com")

    def test_gate1_in_scope(self):
        f = {"url": "https://api.example.com/users"}
        self.assertTrue(self.gate._gate1_scope(f))

    def test_gate1_out_of_scope(self):
        f = {"url": "https://evil.com/steal"}
        self.assertFalse(self.gate._gate1_scope(f))

    def test_gate1_no_url(self):
        f = {"type": "info_disclosure"}
        self.assertTrue(self.gate._gate1_scope(f))

    def test_gate1_internal_ip(self):
        f = {"url": "http://169.254.169.254/latest/meta-data/"}
        self.assertTrue(self.gate._gate1_scope(f))

    def test_gate4_critical_needs_evidence(self):
        f = {"severity": "critical", "evidence": "", "data": "", "payload": "", "url": "https://x.com"}
        self.assertFalse(self.gate._gate4_evidence(f))

    def test_gate4_critical_with_evidence(self):
        f = {"severity": "critical", "evidence": "AWS metadata leaked ami-id", "url": "https://x.com"}
        self.assertTrue(self.gate._gate4_evidence(f))

    def test_gate4_low_minimal(self):
        f = {"severity": "low"}
        self.assertTrue(self.gate._gate4_evidence(f))

    def test_validate_all(self):
        async def _test():
            findings = {
                "critical": [], "info": [],
                "high": [
                    {"type": "ssrf", "url": "https://api.example.com/ssrf",
                     "severity": "high", "evidence": "AWS metadata content found in response body"},
                    {"type": "ssrf", "url": "https://evil.com/steal",
                     "severity": "high", "evidence": "data"},
                ],
                "medium": [], "low": [],
            }
            result = await self.gate.validate_all(findings)
            # evil.com should be filtered by scope gate
            self.assertEqual(len(result["high"]), 1)
            self.assertEqual(result["high"][0]["url"], "https://api.example.com/ssrf")
        asyncio.get_event_loop().run_until_complete(_test())


if __name__ == "__main__":
    unittest.main()
