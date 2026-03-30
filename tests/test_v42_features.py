"""Tests for v4.2 features: demo, proxy, diff, budget, key backup."""
import asyncio
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["NEXUS_DB_KEY"] = "test_key"


# ══════════════════════════════════════════════════════════════════════════════
# Demo Mode
# ══════════════════════════════════════════════════════════════════════════════

from core.demo_mode import get_demo_config, DEMO_TARGETS, TUTORIAL_MESSAGES


class TestDemoMode(unittest.TestCase):
    def test_juice_shop_config(self):
        cfg = get_demo_config("juice-shop")
        self.assertIsNotNone(cfg)
        self.assertIn("3000", cfg["url"])
        self.assertEqual(cfg["name"], "OWASP Juice Shop")

    def test_dvwa_config(self):
        cfg = get_demo_config("dvwa")
        self.assertIsNotNone(cfg)
        self.assertIn("8080", cfg["url"])

    def test_unknown_target(self):
        cfg = get_demo_config("nonexistent")
        self.assertIsNone(cfg)

    def test_all_targets_have_url(self):
        for name, cfg in DEMO_TARGETS.items():
            if name != "custom":
                self.assertTrue(cfg["url"], f"{name} has no URL")

    def test_tutorial_messages(self):
        self.assertGreater(len(TUTORIAL_MESSAGES), 10)
        self.assertIn("phase_0", TUTORIAL_MESSAGES)
        self.assertIn("phase_15", TUTORIAL_MESSAGES)


# ══════════════════════════════════════════════════════════════════════════════
# Proxy Pool
# ══════════════════════════════════════════════════════════════════════════════

from core.proxy_pool import ProxyPool, ProxyInfo


class TestProxyInfo(unittest.TestCase):
    def test_reliability_empty(self):
        p = ProxyInfo(url="http://proxy:8080")
        self.assertEqual(p.reliability, 0.0)

    def test_reliability_mixed(self):
        p = ProxyInfo(url="http://proxy:8080", success_count=8, fail_count=2)
        self.assertEqual(p.reliability, 0.8)


class TestProxyPool(unittest.TestCase):
    def test_empty_pool(self):
        pp = ProxyPool()
        self.assertEqual(pp.size, 0)
        self.assertIsNone(pp.get_next())
        self.assertFalse(pp.is_configured)

    def test_add_proxies(self):
        pp = ProxyPool()
        pp.add("http://proxy1:8080")
        pp.add("socks5://proxy2:1080")
        self.assertEqual(pp.size, 2)
        self.assertTrue(pp.is_configured)

    def test_no_duplicates(self):
        pp = ProxyPool()
        pp.add("http://proxy1:8080")
        pp.add("http://proxy1:8080")
        self.assertEqual(pp.size, 1)

    def test_round_robin(self):
        pp = ProxyPool(strategy="round_robin")
        pp.add("http://p1:8080")
        pp.add("http://p2:8080")
        first = pp.get_next()
        second = pp.get_next()
        self.assertNotEqual(first, second)

    def test_random_strategy(self):
        pp = ProxyPool(strategy="random")
        pp.add("http://p1:8080")
        pp.add("http://p2:8080")
        result = pp.get_next()
        self.assertIsNotNone(result)

    def test_record_failure_marks_dead(self):
        pp = ProxyPool(max_fails=2)
        pp.add("http://bad:8080")
        pp.record_failure("http://bad:8080")
        pp.record_failure("http://bad:8080")
        self.assertEqual(pp.alive_count, 0)

    def test_record_success(self):
        pp = ProxyPool()
        pp.add("http://good:8080")
        pp.record_success("http://good:8080")
        self.assertEqual(pp._proxies[0].success_count, 1)

    def test_curl_proxy_arg_http(self):
        pp = ProxyPool()
        pp.add("http://proxy:8080")
        arg = pp.get_curl_proxy_arg()
        self.assertIn("--proxy", arg)

    def test_curl_proxy_arg_socks5(self):
        pp = ProxyPool()
        pp.add("socks5://proxy:1080")
        arg = pp.get_curl_proxy_arg()
        self.assertIn("--socks5", arg)

    def test_curl_proxy_arg_empty(self):
        pp = ProxyPool()
        self.assertEqual(pp.get_curl_proxy_arg(), "")

    def test_stats(self):
        pp = ProxyPool()
        pp.add("http://p1:8080")
        s = pp.stats()
        self.assertEqual(s["total"], 1)
        self.assertEqual(s["alive"], 1)

    def test_summary_line(self):
        pp = ProxyPool()
        self.assertIn("disabled", pp.summary_line())
        pp.add("http://p1:8080")
        self.assertIn("1/1", pp.summary_line())

    def test_load_from_file(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            f = tmpdir / "proxies.txt"
            f.write_text("http://p1:8080\nsocks5://p2:1080\n# comment\n\nhttp://p3:3128\n")
            pp = ProxyPool()
            pp.load_from_file(str(f))
            self.assertEqual(pp.size, 3)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_protocol_detection(self):
        pp = ProxyPool()
        pp.add("socks5://s:1080")
        pp.add("socks4://s:1081")
        pp.add("https://s:443")
        pp.add("http://s:8080")
        protocols = [p.protocol for p in pp._proxies]
        self.assertEqual(protocols, ["socks5", "socks4", "https", "http"])


# ══════════════════════════════════════════════════════════════════════════════
# Diff Report
# ══════════════════════════════════════════════════════════════════════════════

from reports.diff_report import DiffReporter


class TestDiffReporter(unittest.TestCase):
    def test_finding_hash_deterministic(self):
        h1 = DiffReporter._finding_hash({"type": "xss", "url": "https://t.com"})
        h2 = DiffReporter._finding_hash({"type": "xss", "url": "https://t.com"})
        self.assertEqual(h1, h2)

    def test_finding_hash_different(self):
        h1 = DiffReporter._finding_hash({"type": "xss", "url": "https://t.com"})
        h2 = DiffReporter._finding_hash({"type": "sqli", "url": "https://t.com"})
        self.assertNotEqual(h1, h2)

    def test_compare_no_previous(self):
        diff = DiffReporter()
        current = {
            "critical": [{"type": "ssrf", "url": "u1"}],
            "high": [{"type": "xss", "url": "u2"}],
            "medium": [], "low": [], "info": [],
        }
        result = diff.compare("t.com", current)
        self.assertEqual(result["summary"]["new"], 2)
        self.assertEqual(result["summary"]["fixed"], 0)

    def test_compare_with_kb(self):
        from memory.knowledge import KnowledgeBase
        tmpdir = Path(tempfile.mkdtemp())
        try:
            kb = KnowledgeBase(tmpdir / "test.db")
            # Save old finding
            kb.save_finding("s_old", "t.com", "xss", "high",
                           "https://t.com/old", {"type": "xss", "url": "https://t.com/old"})

            diff = DiffReporter(kb)
            current = {
                "critical": [], "medium": [], "low": [], "info": [],
                "high": [
                    {"type": "xss", "url": "https://t.com/old"},  # recurring
                    {"type": "sqli", "url": "https://t.com/new"},  # new
                ],
            }
            result = diff.compare("t.com", current, "s_new")
            self.assertGreaterEqual(result["summary"]["new"], 1)
            kb.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_generate_markdown(self):
        diff = DiffReporter()
        data = {
            "target": "t.com", "session_id": "s1",
            "generated_at": "2024-01-01",
            "summary": {"total_current": 3, "total_previous": 2, "new": 1, "fixed": 0, "recurring": 2},
            "new_findings": [{"finding": {"type": "ssrf", "url": "u1"}, "severity": "critical"}],
            "fixed_findings": [],
            "recurring_findings": [
                {"finding": {"type": "xss"}, "severity": "high"},
                {"finding": {"type": "cors"}, "severity": "medium"},
            ],
        }
        md = diff.generate_markdown(data)
        self.assertIn("New Findings", md)
        self.assertIn("ssrf", md.lower())
        self.assertIn("Recurring", md)


# ══════════════════════════════════════════════════════════════════════════════
# Budget Advisor
# ══════════════════════════════════════════════════════════════════════════════

from core.budget_advisor import BudgetAdvisor


class TestBudgetAdvisor(unittest.TestCase):
    def test_small_target(self):
        ba = BudgetAdvisor(daily_budget=10.0)
        rec = ba.recommend(subdomains=5, endpoints=50, past_findings=3)
        self.assertEqual(rec.target_size, "small")
        self.assertGreater(rec.recommended_usd, 0)

    def test_medium_target(self):
        ba = BudgetAdvisor(daily_budget=10.0)
        rec = ba.recommend(subdomains=100, endpoints=800)
        self.assertEqual(rec.target_size, "medium")

    def test_large_target(self):
        ba = BudgetAdvisor(daily_budget=20.0)
        rec = ba.recommend(subdomains=500, endpoints=5000)
        self.assertEqual(rec.target_size, "large")

    def test_recommendation_has_breakdown(self):
        ba = BudgetAdvisor()
        rec = ba.recommend(subdomains=50, endpoints=500)
        self.assertIn("layer1_haiku", rec.breakdown)
        self.assertIn("layer2_sonnet", rec.breakdown)

    def test_analyze_efficiency(self):
        ba = BudgetAdvisor(daily_budget=10.0)
        result = ba.analyze(total_findings=50, total_cost=0.25)
        self.assertEqual(result["efficiency"], "excellent")

    def test_analyze_expensive(self):
        ba = BudgetAdvisor(daily_budget=5.0)
        result = ba.analyze(total_findings=2, total_cost=1.0)
        self.assertEqual(result["efficiency"], "expensive")

    def test_analyze_suggestions(self):
        ba = BudgetAdvisor(daily_budget=10.0)
        result = ba.analyze(total_findings=10, total_cost=0.5)
        self.assertIsInstance(result["suggestions"], list)

    def test_tracking(self):
        ba = BudgetAdvisor(daily_budget=10.0)
        ba.start_tracking()
        ba.track("claude-sonnet-4-20250514", 0.01)
        ba.track("llama-3.3-70b-versatile", 0.0)
        self.assertEqual(len(ba._spending), 2)


# ══════════════════════════════════════════════════════════════════════════════
# Key Backup
# ══════════════════════════════════════════════════════════════════════════════

from memory.knowledge import KnowledgeBase


class TestKeyBackup(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.kb = KnowledgeBase(self.tmpdir / "test.db")

    def tearDown(self):
        self.kb.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_backup_key(self):
        backup_path = self.tmpdir / "key_backup.txt"
        result = self.kb.backup_key(backup_path)
        self.assertTrue(result)
        self.assertTrue(backup_path.exists())
        content = backup_path.read_text()
        self.assertIn("NEXUS_KEY_BACKUP:", content)

    def test_restore_key(self):
        backup_path = self.tmpdir / "key_backup.txt"
        self.kb.backup_key(backup_path)
        key = KnowledgeBase.restore_key(backup_path)
        self.assertIsNotNone(key)
        self.assertGreater(len(key), 10)

    def test_restore_nonexistent(self):
        key = KnowledgeBase.restore_key(self.tmpdir / "nope.txt")
        self.assertIsNone(key)


if __name__ == "__main__":
    unittest.main()
