"""Tests for hooks, quality gate, slash commands."""
import asyncio,os,shutil,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════ Hooks Engine ═══════════════════
from core.hooks_engine import HooksEngine, HookResult, create_default_hooks, HOOK_EVENTS

class TestHooksEngine(unittest.TestCase):
    def test_register_and_fire(self):
        engine = HooksEngine()
        called = []
        def my_hook(data, ctx):
            called.append(data)
            return HookResult("my_hook", "test", True)
        engine.register("on_finding", my_hook, "test_hook")
        async def _t():
            results = await engine.fire("on_finding", {"type": "xss"})
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0].success)
        asyncio.get_event_loop().run_until_complete(_t())
        self.assertEqual(len(called), 1)

    def test_priority_order(self):
        engine = HooksEngine()
        order = []
        def hook_a(d, c): order.append("a"); return HookResult("a", "e", True)
        def hook_b(d, c): order.append("b"); return HookResult("b", "e", True)
        engine.register("on_finding", hook_b, "b", priority=50)
        engine.register("on_finding", hook_a, "a", priority=10)
        asyncio.get_event_loop().run_until_complete(engine.fire("on_finding", {}))
        self.assertEqual(order, ["a", "b"])

    def test_abort_stops_chain(self):
        engine = HooksEngine()
        called = []
        def hook1(d, c): called.append(1); return HookResult("h1", "e", True, action="abort")
        def hook2(d, c): called.append(2); return HookResult("h2", "e", True)
        engine.register("on_finding", hook1, "h1", priority=10)
        engine.register("on_finding", hook2, "h2", priority=50)
        asyncio.get_event_loop().run_until_complete(engine.fire("on_finding", {}))
        self.assertEqual(called, [1])  # hook2 should NOT run

    def test_data_modification(self):
        engine = HooksEngine()
        def add_score(d, c):
            d["score"] = 0.9
            return HookResult("scorer", "e", True, modified_data=d)
        engine.register("on_finding", add_score, "scorer")
        async def _t():
            results = await engine.fire("on_finding", {"type": "xss"})
            self.assertEqual(results[0].modified_data["score"], 0.9)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_disable_enable(self):
        engine = HooksEngine()
        called = []
        def h(d, c): called.append(1); return HookResult("h", "e")
        engine.register("on_finding", h, "h1")
        engine.disable(name="h1")
        asyncio.get_event_loop().run_until_complete(engine.fire("on_finding", {}))
        self.assertEqual(len(called), 0)
        engine.enable(name="h1")
        asyncio.get_event_loop().run_until_complete(engine.fire("on_finding", {}))
        self.assertEqual(len(called), 1)

    def test_default_hooks(self):
        engine = create_default_hooks()
        hooks = engine.list_hooks()
        self.assertIn("pre_scan", hooks)
        self.assertIn("on_finding", hooks)
        self.assertIn("post_phase", hooks)

    def test_stats(self):
        engine = HooksEngine()
        engine.register("on_finding", lambda d,c: HookResult("h","e"))
        asyncio.get_event_loop().run_until_complete(engine.fire("on_finding", {}))
        s = engine.stats()
        self.assertEqual(s["total_hooks"], 1)
        self.assertEqual(s["total_fired"], 1)

    def test_hook_events_list(self):
        self.assertIn("pre_scan", HOOK_EVENTS)
        self.assertIn("on_finding_critical", HOOK_EVENTS)
        self.assertGreater(len(HOOK_EVENTS), 10)

# ═══════════════════ Quality Gate ═══════════════════
from core.quality_gate import QualityGate

class TestQualityGate(unittest.TestCase):
    def test_all_gates_pass(self):
        gate = QualityGate()
        finding = {"type": "sqli", "severity": "high", "url": "http://t.com",
                   "evidence": "SQL syntax error in query output confirmed",
                   "confidence": {"score": 0.85, "tier": "HIGH"}}
        result = gate.check(finding, has_report=True, human_approved=True,
                          validation_result={"status": "CONFIRMED"})
        self.assertTrue(result.passed)
        self.assertEqual(len(result.gates_passed), 4)

    def test_low_confidence_fails(self):
        gate = QualityGate()
        finding = {"type": "xss", "severity": "medium", "evidence": "maybe xss here",
                   "confidence": {"score": 0.3, "tier": "LOW"}}
        result = gate.check(finding)
        self.assertIn("confidence", result.gates_failed)

    def test_critical_needs_human(self):
        gate = QualityGate()
        finding = {"type": "rce", "severity": "critical",
                   "evidence": "uid=0(root) command executed successfully confirmed",
                   "confidence": {"score": 0.95, "tier": "HIGH"}}
        result = gate.check(finding, has_report=True, human_approved=False,
                          validation_result={"status": "CONFIRMED"})
        self.assertTrue(result.needs_human_review)
        self.assertIn("human_review", result.gates_failed)

    def test_critical_passes_with_human(self):
        gate = QualityGate()
        finding = {"type": "rce", "severity": "critical",
                   "evidence": "uid=0(root) command output confirmed by retest",
                   "confidence": {"score": 0.95, "tier": "HIGH"}}
        result = gate.check(finding, has_report=True, human_approved=True,
                          validation_result={"status": "CONFIRMED"})
        self.assertTrue(result.passed)

    def test_no_report_fails(self):
        gate = QualityGate()
        finding = {"type": "xss", "severity": "high",
                   "evidence": "reflected xss confirmed with payload execution",
                   "confidence": {"score": 0.8, "tier": "HIGH"}}
        result = gate.check(finding, has_report=False)
        self.assertIn("report", result.gates_failed)

    def test_batch_check(self):
        gate = QualityGate()
        findings = {
            "high": [{"type": "sqli", "severity": "high", "evidence": "SQL error confirmed in query",
                      "confidence": {"score": 0.85, "tier": "HIGH"}}],
            "low": [{"type": "info", "severity": "low", "evidence": "minor",
                     "confidence": {"score": 0.3, "tier": "LOW"}}],
        }
        results = gate.check_batch(findings)
        self.assertGreater(len(results["needs_review"]) + len(results["rejected"]), 0)

    def test_stats(self):
        gate = QualityGate()
        finding = {"type": "xss", "severity": "medium", "evidence": "A"*50,
                   "confidence": {"score": 0.8, "tier": "HIGH"}}
        gate.check(finding, has_report=True, human_approved=True)
        s = gate.stats()
        self.assertEqual(s["checked"], 1)

# ═══════════════════ Slash Commands ═══════════════════
from agents.slash_commands import SlashCommandHandler

class TestSlashCommands(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        try:
            from memory.knowledge_corpus import KnowledgeCorpus
            self.corpus = KnowledgeCorpus(self.tmpdir / "corpus.db")
        except:
            self.corpus = None
        self.handler = SlashCommandHandler(self.corpus)

    def tearDown(self):
        if self.corpus: self.corpus.close()
        shutil.rmtree(self.tmpdir, True)

    def test_is_command(self):
        self.assertTrue(self.handler.is_command("/help"))
        self.assertFalse(self.handler.is_command("hello"))

    def test_help(self):
        async def _t():
            r = await self.handler.handle("/help")
            self.assertIn("Available Commands", r["response"])
        asyncio.get_event_loop().run_until_complete(_t())

    def test_corpus_query(self):
        async def _t():
            r = await self.handler.handle("/corpus sqli")
            self.assertIn("response", r)
            if self.corpus:
                self.assertIn("SQL", r["response"].upper())
        asyncio.get_event_loop().run_until_complete(_t())

    def test_payloads(self):
        async def _t():
            r = await self.handler.handle("/payloads sqli")
            if self.corpus:
                self.assertIn("OR", r["response"])
        asyncio.get_event_loop().run_until_complete(_t())

    def test_wordlist(self):
        async def _t():
            r = await self.handler.handle("/wordlist express")
            self.assertIn("paths", r["response"].lower())
        asyncio.get_event_loop().run_until_complete(_t())

    def test_compare(self):
        async def _t():
            r = await self.handler.handle("/compare")
            self.assertIn("Nexus Hunter", r["response"])
            self.assertIn("PentAGI", r["response"])
        asyncio.get_event_loop().run_until_complete(_t())

    def test_cvss(self):
        async def _t():
            r = await self.handler.handle("/cvss sqli")
            self.assertIn("CVSS", r["response"])
        asyncio.get_event_loop().run_until_complete(_t())

    def test_checklist(self):
        async def _t():
            r = await self.handler.handle("/checklist web")
            self.assertIn("SQL Injection", r["response"])
            self.assertIn("XSS", r["response"])
        asyncio.get_event_loop().run_until_complete(_t())

    def test_unknown_command(self):
        async def _t():
            r = await self.handler.handle("/nonexistent")
            self.assertIn("Unknown", r["response"])
        asyncio.get_event_loop().run_until_complete(_t())

if __name__ == "__main__":
    unittest.main()
