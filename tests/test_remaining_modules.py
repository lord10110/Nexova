"""Tests for agents, reports, memory, integrations, scanners modules."""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["NEXUS_DB_KEY"] = "test_key"


# ══════════════════════════════════════════════════════════════════════════════
# agents/planner.py
# ══════════════════════════════════════════════════════════════════════════════

from agents.planner import PlannerAgent


class TestPlannerAgent(unittest.TestCase):
    def test_creation(self):
        kb = MagicMock()
        kb.get_patterns.return_value = []
        p = PlannerAgent(kb)
        self.assertIsNotNone(p)

    def test_create_plan(self):
        kb = MagicMock()
        kb.get_patterns.return_value = []
        kb.get_pattern.return_value = None
        p = PlannerAgent(kb)
        async def _t():
            plan = await p.create_plan(
                target="https://test.com", mode="standard",
                platform="intigriti", past_errors=[], past_vulns=[],
            )
            self.assertIsInstance(plan, dict)
            self.assertIn("tasks", plan)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_quick_mode_fewer_tasks(self):
        kb = MagicMock()
        kb.get_patterns.return_value = []
        kb.get_pattern.return_value = None
        p = PlannerAgent(kb)
        async def _t():
            quick = await p.create_plan("https://t.com", "quick", "intigriti", [], [])
            deep = await p.create_plan("https://t.com", "deep", "intigriti", [], [])
            self.assertLessEqual(len(quick.get("tasks", [])), len(deep.get("tasks", [])))
        asyncio.get_event_loop().run_until_complete(_t())


# ══════════════════════════════════════════════════════════════════════════════
# agents/reporter.py
# ══════════════════════════════════════════════════════════════════════════════

from agents.reporter import ReporterAgent


class TestReporterAgent(unittest.TestCase):
    def test_creation(self):
        r = ReporterAgent()
        self.assertIsNotNone(r)

    def test_enrich_findings(self):
        r = ReporterAgent()
        findings = {
            "critical": [{"type": "sqli", "url": "https://t.com"}],
            "high": [], "medium": [], "low": [], "info": [],
        }
        enriched = r.enrich_findings_with_cvss(findings)
        self.assertIn("critical", enriched)
        if enriched["critical"]:
            f = enriched["critical"][0]
            self.assertIn("cvss_base", f)


# ══════════════════════════════════════════════════════════════════════════════
# agents/graph_engine.py
# ══════════════════════════════════════════════════════════════════════════════

from agents.graph_engine import GraphChainEngine


class TestGraphChainEngine(unittest.TestCase):
    def test_creation(self):
        g = GraphChainEngine()
        self.assertIsNotNone(g)

    def test_ingest_and_chains(self):
        g = GraphChainEngine()
        findings = {
            "critical": [{"type": "ssrf", "url": "t.com"}],
            "high": [{"type": "xss_reflected", "url": "t.com"}],
            "medium": [{"type": "cors_misconfiguration", "url": "t.com"}],
            "low": [], "info": [],
        }
        g.ingest(findings)
        chains = g.chains()
        self.assertIsInstance(chains, list)

    def test_empty_findings(self):
        g = GraphChainEngine()
        g.ingest({"critical": [], "high": [], "medium": [], "low": [], "info": []})
        chains = g.chains()
        self.assertIsInstance(chains, list)


# ══════════════════════════════════════════════════════════════════════════════
# reports/generator.py
# ══════════════════════════════════════════════════════════════════════════════

from reports.generator import ReportGenerator
from core.scan_engine_v2 import ScanResult


class TestReportGenerator(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.gen = ReportGenerator(self.tmpdir)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_generate_json(self):
        scan = ScanResult(target="test.com", duration=10.0,
                         findings={"critical": [{"type": "sqli", "url": "t.com"}],
                                   "high": [], "medium": [], "low": [], "info": []})
        async def _t():
            reports = await self.gen.generate_all(
                target="test.com", session="s1", platform="intigriti",
                plan={}, intel={}, scan=scan, chains=[], analysis={
                    "total_findings": 1, "total_bounty_eur": 1000,
                    "bounty_breakdown": [],
                }, formats="json",
            )
            self.assertIn("json", reports)
            self.assertTrue(Path(reports["json"]).exists())
            data = json.loads(Path(reports["json"]).read_text())
            self.assertEqual(data["target"], "test.com")
        asyncio.get_event_loop().run_until_complete(_t())

    def test_generate_all_formats(self):
        scan = ScanResult(target="test.com")
        async def _t():
            reports = await self.gen.generate_all(
                target="test.com", session="s1", platform="intigriti",
                plan={}, intel={}, scan=scan, chains=[], analysis={
                    "total_findings": 0, "total_bounty_eur": 0,
                    "bounty_breakdown": [],
                }, formats="all",
            )
            self.assertIn("json", reports)
            self.assertIn("html", reports)
            self.assertIn("md", reports)
        asyncio.get_event_loop().run_until_complete(_t())


# ══════════════════════════════════════════════════════════════════════════════
# memory/learner.py
# ══════════════════════════════════════════════════════════════════════════════

from memory.learner import LearningEngine
from memory.knowledge import KnowledgeBase


class TestLearningEngine(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.kb = KnowledgeBase(self.tmpdir / "test.db")
        self.le = LearningEngine(self.kb)

    def tearDown(self):
        self.kb.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_creation(self):
        self.assertIsNotNone(self.le)


# ══════════════════════════════════════════════════════════════════════════════
# integrations/clawteam.py
# ══════════════════════════════════════════════════════════════════════════════

from integrations.clawteam import ClawTeamManager, ClawTeamConfig, AgentTask


class TestClawTeamManager(unittest.TestCase):
    def test_defaults_disabled(self):
        ct = ClawTeamManager()
        self.assertFalse(ct.is_available)

    def test_cost_control(self):
        cfg = ClawTeamConfig(enabled=False, daily_budget_usd=5.0)
        ct = ClawTeamManager(config=cfg)
        self.assertTrue(ct.can_spend(3.0))
        self.assertFalse(ct.can_spend(6.0))

    def test_summary(self):
        ct = ClawTeamManager()
        s = ct.summary()
        self.assertIn("enabled", s)
        self.assertIn("tasks_dispatched", s)
        self.assertEqual(s["tasks_dispatched"], 0)

    def test_agent_task_duration(self):
        t = AgentTask(task_id="t1", agent_type="free", agent_name="bot",
                      task_type="recon", target="t.com",
                      started_at=100.0, finished_at=110.0)
        self.assertEqual(t.duration_sec(), 10.0)


# ══════════════════════════════════════════════════════════════════════════════
# integrations/platforms.py
# ══════════════════════════════════════════════════════════════════════════════

from integrations.platforms import PlatformManager


class TestPlatformManager(unittest.TestCase):
    def test_creation(self):
        pm = PlatformManager()
        self.assertIsNotNone(pm)

    def test_configured_platforms(self):
        pm = PlatformManager()
        configured = pm.configured_platforms()
        self.assertIsInstance(configured, list)

    def test_status_report(self):
        pm = PlatformManager()
        report = pm.status_report()
        self.assertIsInstance(report, str)


# ══════════════════════════════════════════════════════════════════════════════
# scanners/shuvon_scanners.py
# ══════════════════════════════════════════════════════════════════════════════

from scanners.shuvon_scanners import (
    ShuvonScannerSuite, ShuvonFinding, IDORScanner,
    OAuthTester, RaceConditionTester, GraphQLMutationScanner, AIProbe,
)


class TestShuvonFinding(unittest.TestCase):
    def test_to_dict(self):
        f = ShuvonFinding(scanner="idor", type="idor_object_level",
                          url="https://t.com/api/users/2", severity="high",
                          evidence="Different data returned")
        d = f.to_dict()
        self.assertEqual(d["scanner"], "idor")
        self.assertEqual(d["tool"], "shuvon_idor")
        self.assertEqual(d["severity"], "high")


class TestIDORScanner(unittest.TestCase):
    def test_find_id_endpoints(self):
        scanner = IDORScanner()
        endpoints = [
            "https://t.com/api/users/123",
            "https://t.com/api/orders/456/items",
            "https://t.com/search?q=test",
            "https://t.com/profile?user_id=789",
            "https://t.com/static/style.css",
        ]
        candidates = scanner._find_id_endpoints(endpoints)
        urls_found = [c["url"] for c in candidates]
        self.assertIn("https://t.com/api/users/123", urls_found)
        self.assertIn("https://t.com/profile?user_id=789", urls_found)
        self.assertNotIn("https://t.com/search?q=test", urls_found)
        self.assertNotIn("https://t.com/static/style.css", urls_found)

    def test_is_error_response(self):
        self.assertTrue(IDORScanner._is_error_response('{"error": "not found"}'))
        self.assertTrue(IDORScanner._is_error_response("404 Page Not Found"))
        self.assertFalse(IDORScanner._is_error_response('{"id": 1, "name": "John"}'))

    def test_contains_data_indicators(self):
        self.assertTrue(IDORScanner._contains_data_indicators('{"id": 1, "email": "test@t.com", "name": "Test"}'))
        self.assertFalse(IDORScanner._contains_data_indicators("plain text no data"))

    def test_fingerprint_response_json(self):
        scanner = IDORScanner()
        fp = scanner._fingerprint_response('{"id": 1, "name": "John", "email": "j@t.com"}')
        self.assertTrue(fp["is_json"])
        self.assertIn("id", fp["keys"])
        self.assertTrue(fp["has_pii"])

    def test_fingerprint_response_plain(self):
        scanner = IDORScanner()
        fp = scanner._fingerprint_response("Hello World")
        self.assertFalse(fp["is_json"])

    def test_detect_leaked_fields(self):
        scanner = IDORScanner()
        leaked = scanner._detect_leaked_fields('{"email": "test@t.com", "phone": "123", "status": "active"}')
        self.assertIn("email", leaked)
        self.assertIn("phone", leaked)
        self.assertNotIn("status", leaked)


class TestOAuthTester(unittest.TestCase):
    def test_find_oauth_endpoints(self):
        tester = OAuthTester()
        eps = tester._find_oauth_endpoints("https://t.com", [
            "https://t.com/oauth/callback",
            "https://t.com/api/data",
        ])
        self.assertTrue(any("oauth" in e for e in eps))


class TestRaceConditionTester(unittest.TestCase):
    def test_filter_candidates(self):
        tester = RaceConditionTester()
        eps = [
            "https://t.com/checkout",
            "https://t.com/api/transfer",
            "https://t.com/about",
            "https://t.com/redeem-coupon",
        ]
        candidates = tester._filter_race_candidates(eps)
        self.assertIn("https://t.com/checkout", candidates)
        self.assertIn("https://t.com/api/transfer", candidates)
        self.assertNotIn("https://t.com/about", candidates)


class TestShuvonScannerSuite(unittest.TestCase):
    def test_creation(self):
        suite = ShuvonScannerSuite()
        self.assertIsNotNone(suite)

    def test_summary_empty(self):
        suite = ShuvonScannerSuite()
        s = suite.summary()
        self.assertEqual(s["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
