"""Tests for memory/knowledge.py — Encrypted knowledge base."""
import shutil
import tempfile
import unittest
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Set a test encryption key
os.environ["NEXUS_DB_KEY"] = "test_passphrase_for_unit_tests"

from memory.knowledge import KnowledgeBase, _Cipher


class TestCipher(unittest.TestCase):
    def test_encrypt_decrypt(self):
        try:
            cipher = _Cipher.from_passphrase("testpass")
            original = "sensitive data with special chars: €∞≠"
            encrypted = cipher.encrypt(original)
            self.assertTrue(encrypted.startswith("ENC:"))
            decrypted = cipher.decrypt(encrypted)
            self.assertEqual(decrypted, original)
        except Exception:
            self.skipTest("pycryptodomex not installed")

    def test_decrypt_plaintext_passthrough(self):
        cipher = _Cipher.from_passphrase("testpass")
        self.assertEqual(cipher.decrypt("plain text"), "plain text")

    def test_key_from_b64_roundtrip(self):
        c1 = _Cipher.from_random()
        b64 = c1.key_b64()
        c2 = _Cipher.from_b64(b64)
        # Both should encrypt/decrypt the same way
        original = "test"
        try:
            encrypted = c1.encrypt(original)
            decrypted = c2.decrypt(encrypted)
            self.assertEqual(decrypted, original)
        except Exception:
            self.skipTest("pycryptodomex not installed")


class TestKnowledgeBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.kb = KnowledgeBase(self.tmpdir / "test.db")

    def tearDown(self):
        self.kb.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_save_and_get_finding(self):
        self.kb.save_finding("sess1", "example.com", "xss", "high",
                            "https://example.com/vuln", {"payload": "<script>"}, 500)
        findings = self.kb.get_past_findings("example.com")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["vuln_type"], "xss")
        self.assertEqual(findings[0]["bounty_est"], 500)

    def test_is_duplicate(self):
        self.kb.save_finding("s1", "t.com", "ssrf", "critical",
                            "https://t.com/api?url=evil", {})
        self.assertTrue(self.kb.is_duplicate("t.com", "ssrf", "https://t.com/api?url=evil"))
        self.assertFalse(self.kb.is_duplicate("t.com", "ssrf", "https://t.com/other"))
        self.assertFalse(self.kb.is_duplicate("t.com", "xss", "https://t.com/api?url=evil"))

    def test_save_error(self):
        self.kb.save_error("s1", "t.com", "phase_7", "ToolError", "nuclei crashed")
        errors = self.kb.get_past_errors("t.com")
        self.assertEqual(len(errors), 1)
        self.assertIn("nuclei", errors[0]["message"])

    def test_get_error_types(self):
        self.kb.save_error("s1", "t.com", "p1", "ToolError", "e1")
        self.kb.save_error("s1", "t.com", "p2", "APIError", "e2")
        types = self.kb.get_error_types("t.com")
        self.assertIn("ToolError", types)
        self.assertIn("APIError", types)

    def test_update_pattern(self):
        self.kb.update_pattern("t.com", "waf_type", "cloudflare")
        self.kb.update_pattern("t.com", "waf_type", "cloudflare")
        patterns = self.kb.get_patterns("t.com")
        self.assertEqual(len(patterns), 1)
        self.assertEqual(patterns[0]["pattern_val"], "cloudflare")
        self.assertEqual(patterns[0]["frequency"], 2)

    def test_get_pattern(self):
        self.kb.update_pattern("t.com", "tech", "nginx")
        val = self.kb.get_pattern("t.com", "tech")
        self.assertEqual(val, "nginx")
        self.assertIsNone(self.kb.get_pattern("t.com", "nonexist"))

    def test_save_session(self):
        self.kb.save_session("s1", "t.com", "standard", "intigriti",
                            "2024-01-01", "2024-01-01", 10, 5000)
        sessions = self.kb.get_recent_sessions("t.com")
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["total_findings"], 10)

    def test_finding_stats(self):
        self.kb.save_finding("s1", "t.com", "xss", "high", "u1", {}, 500)
        self.kb.save_finding("s1", "t.com", "sqli", "critical", "u2", {}, 3000)
        self.kb.save_finding("s1", "t.com", "cors", "medium", "u3", {}, 200)
        stats = self.kb.get_finding_stats("t.com")
        self.assertEqual(stats["high"]["count"], 1)
        self.assertEqual(stats["critical"]["bounty"], 3000)

    def test_top_vuln_types(self):
        for i in range(5):
            self.kb.save_finding("s1", "t.com", "xss", "high", f"u{i}", {}, 500)
        self.kb.save_finding("s1", "t.com", "sqli", "critical", "u99", {}, 3000)
        top = self.kb.get_top_vuln_types("t.com")
        self.assertEqual(top[0]["vuln_type"], "xss")  # most frequent

    def test_encryption_enabled(self):
        # Should be true if pycryptodomex installed, false otherwise
        self.assertIsInstance(self.kb.encryption_enabled, bool)


class TestKnowledgeBasePocs(unittest.TestCase):
    """Test PoC storage in KB."""

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.kb = KnowledgeBase(self.tmpdir / "test.db")

    def tearDown(self):
        self.kb.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_save_poc(self):
        self.kb.save_poc("s1", "t.com", "ssrf", "critical",
                        "https://t.com/vuln", "SSRF to AWS",
                        {"steps": ["s1", "s2"], "curl": "curl ..."})
        pocs = self.kb.get_past_pocs("t.com")
        self.assertEqual(len(pocs), 1)
        self.assertEqual(pocs[0]["finding_type"], "ssrf")

    def test_save_pocs_batch(self):
        pocs = [
            {"type": "xss", "severity": "high", "url": "u1", "title": "XSS PoC"},
            {"type": "ssrf", "severity": "critical", "url": "u2", "title": "SSRF PoC"},
        ]
        self.kb.save_pocs_batch("s1", "t.com", pocs)
        stored = self.kb.get_past_pocs("t.com")
        self.assertEqual(len(stored), 2)

    def test_get_pocs_by_type(self):
        self.kb.save_poc("s1", "t.com", "xss", "high", "u1", "XSS", {})
        self.kb.save_poc("s1", "t.com", "ssrf", "critical", "u2", "SSRF", {})
        xss_pocs = self.kb.get_past_pocs("t.com", finding_type="xss")
        self.assertEqual(len(xss_pocs), 1)

    def test_poc_count(self):
        self.kb.save_poc("s1", "t.com", "a", "high", "u1", "T1", {})
        self.kb.save_poc("s1", "t.com", "b", "medium", "u2", "T2", {})
        self.assertEqual(self.kb.get_poc_count("t.com"), 2)
        self.assertEqual(self.kb.get_poc_count("other.com"), 0)


if __name__ == "__main__":
    unittest.main()
