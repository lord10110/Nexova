"""Tests for core modules: scan_engine_v2, orchestrator, stealth, maestro, bounty_intel, notifier."""
import asyncio
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ══════════════════════════════════════════════════════════════════════════════
# scan_engine_v2
# ══════════════════════════════════════════════════════════════════════════════

from core.scan_engine_v2 import (
    run_cmd, set_global_rate_limiter, set_global_auth_handler,
    get_auth_curl_args, FPFilter, WAFEngine, ScanResult, _rua, _tool,
)


class TestRunCmd(unittest.TestCase):
    def test_simple_command(self):
        async def _t():
            ok, out = await run_cmd("echo hello_world", timeout=5)
            self.assertTrue(ok)
            self.assertIn("hello_world", out)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_failing_command(self):
        async def _t():
            ok, out = await run_cmd("false", timeout=5)
            self.assertFalse(ok)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_timeout(self):
        async def _t():
            ok, out = await run_cmd("sleep 10", timeout=1)
            self.assertFalse(ok)
            self.assertIn("TIMEOUT", out)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_with_domain_rate_limit(self):
        from core.rate_limiter import AdaptiveRateLimiter
        rl = AdaptiveRateLimiter(default_rps=100, min_delay=0.001)
        set_global_rate_limiter(rl)
        async def _t():
            ok, out = await run_cmd("echo rated", timeout=5, domain="test.com")
            self.assertTrue(ok)
        asyncio.get_event_loop().run_until_complete(_t())
        set_global_rate_limiter(None)

    def test_global_auth_handler(self):
        from core.auth_handler import AuthHandler
        ah = AuthHandler()
        ah.configure_bearer("test123")
        set_global_auth_handler(ah)
        args = get_auth_curl_args()
        self.assertIn("test123", args)
        set_global_auth_handler(None)


class TestFPFilter(unittest.TestCase):
    def test_is_error_page(self):
        self.assertTrue(FPFilter.is_error_page("404 Not Found"))
        self.assertTrue(FPFilter.is_error_page("<title>403 Forbidden</title>"))
        self.assertFalse(FPFilter.is_error_page("Welcome to our site"))

    def test_has_signal_sql(self):
        self.assertTrue(FPFilter.has_signal("SQL syntax error near", "sql_error"))
        self.assertFalse(FPFilter.has_signal("Normal page content", "sql_error"))

    def test_has_signal_aws(self):
        self.assertTrue(FPFilter.has_signal("ami-id: i-12345", "aws_metadata"))
        self.assertFalse(FPFilter.has_signal("normal content", "aws_metadata"))

    def test_confirm_host_header(self):
        self.assertTrue(FPFilter.confirm_host_header("Host is evil.com here", "evil.com"))
        self.assertFalse(FPFilter.confirm_host_header("Normal content", "evil.com"))

    def test_confirm_ssrf(self):
        self.assertTrue(FPFilter.confirm_ssrf("instance-id security-credentials"))
        self.assertFalse(FPFilter.confirm_ssrf("nothing here"))

    def test_confirm_cors(self):
        headers = "Access-Control-Allow-Origin: https://evil.com\nAccess-Control-Allow-Credentials: true"
        mis, creds = FPFilter.confirm_cors(headers, "https://evil.com")
        self.assertTrue(mis)
        self.assertTrue(creds)

    def test_confirm_redirect(self):
        self.assertTrue(FPFilter.confirm_redirect("https://evil.com/steal", "evil.com"))
        self.assertFalse(FPFilter.confirm_redirect("https://safe.com", "evil.com"))

    def test_confirm_ssti(self):
        self.assertTrue(FPFilter.confirm_ssti("result is 7777 here", "7777"))
        self.assertFalse(FPFilter.confirm_ssti("no math here", "7777"))


class TestScanResult(unittest.TestCase):
    def test_defaults(self):
        sr = ScanResult(target="test.com")
        self.assertEqual(sr.target, "test.com")
        self.assertEqual(sr.duration, 0.0)
        self.assertIn("critical", sr.findings)
        self.assertEqual(len(sr.subdomains), 0)

    def test_waf_type(self):
        sr = ScanResult(target="t.com", waf_type="cloudflare")
        self.assertEqual(sr.waf_type, "cloudflare")


class TestUserAgent(unittest.TestCase):
    def test_rua_returns_string(self):
        ua = _rua()
        self.assertIsInstance(ua, str)
        self.assertIn("Mozilla", ua)


class TestWAFEngine(unittest.TestCase):
    def test_curl_headers(self):
        evasion = {"X-Forwarded-For": "1.2.3.4", "User-Agent": "test"}
        result = WAFEngine.curl_headers(evasion)
        self.assertIn("X-Forwarded-For", result)


# ══════════════════════════════════════════════════════════════════════════════
# orchestrator
# ══════════════════════════════════════════════════════════════════════════════

from core.orchestrator import ToolOrchestrator, tool_available, audit_tools, ToolResult


class TestToolAvailable(unittest.TestCase):
    def test_echo_available(self):
        self.assertTrue(tool_available("echo"))

    def test_nonexistent_tool(self):
        self.assertFalse(tool_available("nonexistent_tool_xyz_12345"))


class TestToolOrchestrator(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.orch = ToolOrchestrator(self.tmpdir)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_run_tool_success(self):
        async def _t():
            r = await self.orch.run_tool(["echo", "test"], "echo_test", timeout=5)
            self.assertTrue(r.success)
            self.assertIn("test", r.output)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_run_tool_not_installed(self):
        async def _t():
            r = await self.orch.run_tool(["nonexistent_xyz"], "missing", timeout=5)
            self.assertFalse(r.success)
            self.assertEqual(r.error, "not_installed")
        asyncio.get_event_loop().run_until_complete(_t())

    def test_summary(self):
        async def _t():
            await self.orch.run_tool(["echo", "x"], "test", timeout=5)
            s = self.orch.summary()
            self.assertGreater(s["tools_run"], 0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_set_rate_limiter(self):
        from core.rate_limiter import AdaptiveRateLimiter
        rl = AdaptiveRateLimiter()
        self.orch.set_rate_limiter(rl, "test.com")
        self.assertEqual(self.orch._domain, "test.com")

    def test_audit_tools(self):
        results = audit_tools()
        self.assertIsInstance(results, dict)
        self.assertIn("curl", results)


# ══════════════════════════════════════════════════════════════════════════════
# stealth
# ══════════════════════════════════════════════════════════════════════════════

from core.stealth import StealthEngine


class TestStealthEngine(unittest.TestCase):
    def test_headers(self):
        se = StealthEngine(waf="cloudflare")
        h = se.headers()
        self.assertIn("User-Agent", h)
        self.assertIn("CF-Connecting-IP", h)

    def test_headers_generic(self):
        se = StealthEngine(waf="generic")
        h = se.headers()
        self.assertIn("X-Forwarded-For", h)

    def test_set_waf(self):
        se = StealthEngine()
        se.set_waf("AKAMAI")
        self.assertEqual(se.waf, "akamai")

    def test_proxy_rotation(self):
        se = StealthEngine(proxies=["http://p1:8080", "http://p2:8080"])
        p1 = se.proxy()
        p2 = se.proxy()
        self.assertIsNotNone(p1)
        self.assertNotEqual(p1, p2)

    def test_no_proxy(self):
        se = StealthEngine()
        self.assertIsNone(se.proxy())

    def test_stats(self):
        se = StealthEngine(waf="aws_waf")
        s = se.stats()
        self.assertEqual(s["waf"], "aws_waf")
        self.assertEqual(s["requests"], 0)

    def test_set_rate_limiter(self):
        from core.rate_limiter import AdaptiveRateLimiter
        rl = AdaptiveRateLimiter()
        se = StealthEngine()
        se.set_rate_limiter(rl)
        self.assertIsNotNone(se._rate_limiter)


# ══════════════════════════════════════════════════════════════════════════════
# maestro
# ══════════════════════════════════════════════════════════════════════════════

from core.maestro import SystemState, MaestroResourceManager


class TestSystemState(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(SystemState.MODE, "MAX_POWER")
        self.assertTrue(SystemState.AI_ENABLED)
        self.assertTrue(SystemState.RUNNING)

    def test_snapshot(self):
        s = SystemState.snapshot()
        self.assertIn("mode", s)
        self.assertIn("ai_enabled", s)
        self.assertIn("ram", s)


class TestMaestroResourceManager(unittest.TestCase):
    def test_creation(self):
        m = MaestroResourceManager()
        self.assertIsNotNone(m)

    def test_status_line(self):
        m = MaestroResourceManager()
        line = m.status_line()
        self.assertIsInstance(line, str)


# ══════════════════════════════════════════════════════════════════════════════
# bounty_intel
# ══════════════════════════════════════════════════════════════════════════════

from core.bounty_intel import BountyIntel, Platform


class TestBountyIntelDetailed(unittest.TestCase):
    def test_all_vuln_types(self):
        bi = BountyIntel(Platform.INTIGRITI)
        vuln_types = ["xss_reflected", "xss_stored", "sqli", "ssrf", "ssrf_aws_metadata",
                      "ssti", "idor", "rce", "auth_bypass"]
        for vt in vuln_types:
            est = bi.estimate(vt, "high", {})
            self.assertIsInstance(est, (int, float), f"Failed for {vt}")

    def test_severity_ordering(self):
        bi = BountyIntel(Platform.INTIGRITI)
        low = bi.estimate("sqli", "low", {})
        high = bi.estimate("sqli", "critical", {})
        self.assertGreaterEqual(high, low)

    def test_platform_enum(self):
        for p in Platform:
            self.assertIsInstance(p.value, str)


# ══════════════════════════════════════════════════════════════════════════════
# notifier (structure test — no actual sending)
# ══════════════════════════════════════════════════════════════════════════════

from core.notifier import NotificationEngine


class TestNotificationEngine(unittest.TestCase):
    def test_creation(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            ne = NotificationEngine(tmpdir)
            self.assertIsNotNone(ne)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
