"""Tests for v4.3b: expanded platforms, advanced stealth, task distributor, lite mode."""
import asyncio
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ══════════════════════════════════════════════════════════════════════════════
# Expanded Platforms
# ══════════════════════════════════════════════════════════════════════════════

from integrations.platforms import (
    PlatformManager, HackerOneAPI, SynackAPI, BugbaseAPI
)


class TestHackerOneAPI(unittest.TestCase):
    def test_not_configured_by_default(self):
        api = HackerOneAPI()
        self.assertFalse(api.is_configured)

    def test_configured_with_env(self):
        os.environ["HACKERONE_API_USER"] = "test"
        os.environ["HACKERONE_API_TOKEN"] = "test"
        try:
            api = HackerOneAPI()
            self.assertTrue(api.is_configured)
        finally:
            del os.environ["HACKERONE_API_USER"]
            del os.environ["HACKERONE_API_TOKEN"]


class TestSynackAPI(unittest.TestCase):
    def test_not_configured(self):
        api = SynackAPI()
        self.assertFalse(api.is_configured)


class TestBugbaseAPI(unittest.TestCase):
    def test_not_configured(self):
        api = BugbaseAPI()
        self.assertFalse(api.is_configured)


class TestExpandedPlatformManager(unittest.TestCase):
    def test_has_5_platforms(self):
        pm = PlatformManager()
        self.assertTrue(hasattr(pm, 'hackerone'))
        self.assertTrue(hasattr(pm, 'synack'))
        self.assertTrue(hasattr(pm, 'bugbase'))

    def test_status_report_all(self):
        pm = PlatformManager()
        report = pm.status_report()
        self.assertIn("8", report)  # 8 platforms


# ══════════════════════════════════════════════════════════════════════════════
# Advanced Stealth
# ══════════════════════════════════════════════════════════════════════════════

from core.stealth import StealthEngine, _poisson_delay, BROWSER_HEADERS


class TestPoissonDelay(unittest.TestCase):
    def test_positive(self):
        for _ in range(100):
            d = _poisson_delay(0.5)
            self.assertGreater(d, 0)

    def test_distribution(self):
        delays = [_poisson_delay(1.0) for _ in range(1000)]
        avg = sum(delays) / len(delays)
        self.assertAlmostEqual(avg, 1.0, delta=0.3)


class TestAdvancedStealth(unittest.TestCase):
    def test_browser_mode(self):
        se = StealthEngine()
        se.enable_browser_mode()
        h = se.headers()
        self.assertIn("Sec-Ch-Ua", h)
        self.assertIn("Sec-Fetch-Dest", h)

    def test_jitter_modes(self):
        for mode in ("poisson", "uniform", "fixed"):
            se = StealthEngine(jitter_mode=mode)
            self.assertEqual(se._jitter_mode, mode)

    def test_stats_includes_jitter(self):
        se = StealthEngine(jitter_mode="poisson")
        se.enable_browser_mode()
        s = se.stats()
        self.assertEqual(s["jitter_mode"], "poisson")
        self.assertTrue(s["browser_mode"])

    def test_waf_imperva(self):
        se = StealthEngine(waf="imperva")
        h = se.headers()
        self.assertIn("X-Forwarded-For", h)

    def test_more_user_agents(self):
        from core.stealth import UAS
        self.assertGreaterEqual(len(UAS), 8)


# ══════════════════════════════════════════════════════════════════════════════
# Task Distributor
# ══════════════════════════════════════════════════════════════════════════════

from core.task_distributor import TaskDistributor, Task


class TestTask(unittest.TestCase):
    def test_priority_ordering(self):
        t1 = Task(priority=0, name="critical", fn=lambda: None)
        t2 = Task(priority=2, name="normal", fn=lambda: None)
        self.assertLess(t1, t2)

    def test_default_status(self):
        t = Task(priority=1, name="test", fn=lambda: None)
        self.assertEqual(t.status, "pending")


class TestTaskDistributor(unittest.TestCase):
    def test_empty(self):
        td = TaskDistributor()
        async def _t():
            results = await td.run_all()
            self.assertEqual(len(results), 0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_run_tasks(self):
        td = TaskDistributor(max_workers=3)
        async def _t():
            async def task_a(): return "a"
            async def task_b(): return "b"
            async def task_c(): return "c"
            td.add_task("a", task_a, priority=1)
            td.add_task("b", task_b, priority=2)
            td.add_task("c", task_c, priority=0)  # highest priority
            results = await td.run_all()
            self.assertEqual(len(results), 3)
            self.assertEqual(results["a"].result, "a")
            self.assertEqual(results["c"].status, "done")
        asyncio.get_event_loop().run_until_complete(_t())

    def test_failure_retry(self):
        td = TaskDistributor(max_workers=1)
        call_count = 0
        async def _t():
            nonlocal call_count
            async def flaky():
                nonlocal call_count
                call_count += 1
                if call_count < 2:
                    raise ValueError("fail")
                return "ok"
            td.add_task("flaky", flaky, retries=3)
            results = await td.run_all()
            self.assertEqual(results["flaky"].status, "done")
            self.assertEqual(results["flaky"].result, "ok")
        asyncio.get_event_loop().run_until_complete(_t())

    def test_progress(self):
        td = TaskDistributor()
        async def _t():
            async def fn(): return 1
            td.add_task("x", fn)
            await td.run_all()
            p = td.progress()
            self.assertEqual(p["completed"], 1)
            self.assertEqual(p["progress_pct"], 100.0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_summary(self):
        td = TaskDistributor(max_workers=2)
        async def _t():
            async def fn(): return 1
            td.add_task("a", fn)
            td.add_task("b", fn)
            await td.run_all()
            s = td.summary()
            self.assertEqual(s["total"], 2)
            self.assertEqual(s["completed"], 2)
            self.assertEqual(s["max_workers"], 2)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_get_result(self):
        td = TaskDistributor()
        async def _t():
            async def fn(): return 42
            td.add_task("answer", fn)
            await td.run_all()
            self.assertEqual(td.get_result("answer"), 42)
            self.assertIsNone(td.get_result("nonexistent"))
        asyncio.get_event_loop().run_until_complete(_t())


# ══════════════════════════════════════════════════════════════════════════════
# Lite Mode
# ══════════════════════════════════════════════════════════════════════════════

from core.lite_mode import LiteScanner


class TestLiteScanner(unittest.TestCase):
    def test_creation(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            ls = LiteScanner("https://example.com", workspace=tmpdir)
            self.assertEqual(ls.target, "https://example.com")
            self.assertEqual(ls.mode, "quick")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_check_headers_missing(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            ls = LiteScanner("https://test.com", workspace=tmpdir)
            findings = ls._check_headers("HTTP/1.1 200 OK\nContent-Type: text/html")
            types = [f["type"] for f in findings]
            self.assertIn("missing_security_header", types)
            self.assertGreater(len(findings), 0)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_check_headers_all_present(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            ls = LiteScanner("https://test.com", workspace=tmpdir)
            headers = ("HTTP/1.1 200 OK\n"
                      "Strict-Transport-Security: max-age=31536000\n"
                      "Content-Security-Policy: default-src 'self'\n"
                      "X-Frame-Options: DENY\n"
                      "X-Content-Type-Options: nosniff\n")
            findings = ls._check_headers(headers)
            self.assertEqual(len(findings), 0)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_generate_report(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            ls = LiteScanner("https://test.com", workspace=tmpdir)
            ls.findings["high"].append({"type": "xss", "url": "u", "severity": "high"})
            path = ls._generate_report(5.0, ["test.com"])
            self.assertTrue(Path(path).exists())
            self.assertIn("lite_", path)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
