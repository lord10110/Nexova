"""Tests for core/bounty_intel.py + Integration tests."""
import asyncio
import shutil
import tempfile
import unittest
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.bounty_intel import BountyIntel, Platform


class TestBountyIntel(unittest.TestCase):
    def test_intigriti_estimation(self):
        bi = BountyIntel(Platform.INTIGRITI)
        est = bi.estimate("ssrf_aws_metadata", "critical", {})
        self.assertGreater(est, 0)

    def test_xss_estimation(self):
        bi = BountyIntel(Platform.INTIGRITI)
        est = bi.estimate("xss_reflected", "medium", {})
        self.assertGreater(est, 0)

    def test_unknown_vuln_type(self):
        bi = BountyIntel(Platform.INTIGRITI)
        est = bi.estimate("unknown_custom_type", "high", {})
        # Should return some default, not crash
        self.assertIsInstance(est, (int, float))

    def test_different_platforms(self):
        for platform in [Platform.INTIGRITI, Platform.YESWEHACK,
                         Platform.HACKERONE, Platform.BUGCROWD]:
            bi = BountyIntel(platform)
            est = bi.estimate("sqli", "critical", {})
            self.assertIsInstance(est, (int, float))


# ══════════════════════════════════════════════════════════════════════════════
# Integration Tests — Component interaction chains
# ══════════════════════════════════════════════════════════════════════════════

class TestRateLimiterScanEngineIntegration(unittest.TestCase):
    """Test rate limiter ↔ scan_engine run_cmd integration."""

    def test_run_cmd_with_domain(self):
        from core.rate_limiter import AdaptiveRateLimiter
        from core.scan_engine_v2 import run_cmd, set_global_rate_limiter

        rl = AdaptiveRateLimiter(default_rps=100, max_concurrent=5, min_delay=0.001)
        set_global_rate_limiter(rl)

        async def _test():
            ok, output = await run_cmd("echo hello", timeout=5, domain="test.com")
            self.assertTrue(ok)
            self.assertIn("hello", output)
            # Rate limiter should have recorded
            state = rl._get_domain("test.com")
            self.assertGreater(state.total_requests, 0)

        asyncio.get_event_loop().run_until_complete(_test())

        # Cleanup
        set_global_rate_limiter(None)

    def test_run_cmd_without_domain(self):
        from core.scan_engine_v2 import run_cmd, set_global_rate_limiter
        set_global_rate_limiter(None)

        async def _test():
            ok, output = await run_cmd("echo test", timeout=5)
            self.assertTrue(ok)

        asyncio.get_event_loop().run_until_complete(_test())


class TestAuthScanEngineIntegration(unittest.TestCase):
    """Test auth handler ↔ scan_engine integration."""

    def test_auth_headers_available(self):
        from core.auth_handler import AuthHandler
        from core.scan_engine_v2 import set_global_auth_handler, get_auth_curl_args

        auth = AuthHandler()
        auth.configure_bearer("test_token_abc")
        set_global_auth_handler(auth)

        args = get_auth_curl_args()
        self.assertIn("Authorization", args)
        self.assertIn("test_token_abc", args)

        set_global_auth_handler(None)


class TestValidatorKBIntegration(unittest.TestCase):
    """Test validator ↔ knowledge base dedup integration."""

    def test_4gate_duplicate_check(self):
        from core.validator_omega import FourGateValidator
        from memory.knowledge import KnowledgeBase

        tmpdir = Path(tempfile.mkdtemp())
        try:
            kb = KnowledgeBase(tmpdir / "test.db")
            # Save a known finding
            kb.save_finding("s1", "t.com", "xss", "high", "https://t.com/vuln", {})

            gate = FourGateValidator("t.com", knowledge_base=kb)
            # Same finding should be detected as duplicate
            f = {"type": "xss", "url": "https://t.com/vuln", "severity": "high"}
            self.assertFalse(gate._gate2_duplicate(f))

            # Different URL should pass
            f2 = {"type": "xss", "url": "https://t.com/other", "severity": "high"}
            self.assertTrue(gate._gate2_duplicate(f2))

            kb.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestCheckpointResumeIntegration(unittest.TestCase):
    """Test checkpoint save → load → resume flow."""

    def test_full_checkpoint_flow(self):
        from core.checkpoint import CheckpointManager

        tmpdir = Path(tempfile.mkdtemp())
        try:
            # Simulate scan that crashes after phase 6
            cp1 = CheckpointManager(tmpdir, "nexus_crash_test")
            cp1.save("phase_1_scope", {"scope": {"in_scope": True}})
            cp1.save("phase_2_plan", {"plan": {"tasks": 10}})
            cp1.save("phase_3_research", {"intel": {"subs": 5}})
            cp1.save("phase_4_subs", {"subdomains": ["a.com", "b.com"]})
            cp1.save("phase_5_probe", {"hosts": [{"url": "https://a.com"}]})
            cp1.save("phase_6_urls", {"urls": ["https://a.com/api"]})
            # "crash" happens here — no phase_7

            # Resume: new instance
            cp2 = CheckpointManager(tmpdir, "nexus_crash_test")
            state = cp2.load()
            self.assertEqual(state["last_phase"], "phase_6_urls")
            self.assertEqual(cp2.get_resume_phase(), "phase_7_nuclei")

            # Phases 1-6 should be skippable
            for i in range(1, 7):
                phase = f"phase_{i}_" + ["scope", "plan", "research", "subs", "probe", "urls"][i - 1]
                self.assertTrue(cp2.should_skip(phase), f"{phase} should be skippable")

            # Phase 7 should NOT be skippable
            self.assertFalse(cp2.should_skip("phase_7_nuclei"))

            # Data from phase 4 should be retrievable
            subs_data = cp2.get_phase_data("phase_4_subs")
            self.assertEqual(subs_data["subdomains"], ["a.com", "b.com"])

        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestPluginScannerIntegration(unittest.TestCase):
    """Test plugin scanner → findings merge flow."""

    def test_plugin_findings_merge(self):
        from core.plugin_manager import PluginManager

        tmpdir = Path(tempfile.mkdtemp())
        plugins_dir = tmpdir / "plugins"
        plugins_dir.mkdir()

        # Create a simple scanner plugin
        (plugins_dir / "test_scanner.py").write_text('''
PLUGIN_META = {"name": "IntegTest", "type": "scanner", "version": "1.0"}
class Plugin:
    async def run(self, target, endpoints, **kwargs):
        return {"critical": [], "high": [{"type": "test", "url": target, "severity": "high"}],
                "medium": [], "low": [], "info": []}
''')

        pm = PluginManager(plugins_dir)
        pm.discover()
        pm.load_all()

        async def _test():
            results = await pm.run_scanner_plugins("https://test.com", [])
            self.assertEqual(len(results["high"]), 1)
            self.assertEqual(results["high"][0]["plugin"], "IntegTest")

        asyncio.get_event_loop().run_until_complete(_test())
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
