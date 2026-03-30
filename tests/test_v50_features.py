"""Tests for v5.0: agentic orchestrator, API tokens, webhooks, knowledge graph, isolation."""
import asyncio,json,os,shutil,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════ Agentic Orchestrator ═══════════════════
from agents.agentic_orchestrator import (
    AgenticOrchestrator, AgentContext, AgentDecision, PhaseAgent, AdvisorMode
)

class TestAgentContext(unittest.TestCase):
    def test_defaults(self):
        ctx = AgentContext()
        self.assertEqual(ctx.total_findings, 0)
        self.assertEqual(len(ctx.findings["critical"]), 0)
    def test_to_ai_prompt(self):
        ctx = AgentContext(target="test.com", mode="deep")
        prompt = ctx.to_ai_prompt()
        self.assertIn("test.com", prompt)
        self.assertIn("deep", prompt)

class TestAdvisorMode(unittest.TestCase):
    def test_disabled_auto_approves(self):
        adv = AdvisorMode(enabled=False)
        async def _t():
            r = await adv.request_approval("p1", "test")
            self.assertEqual(r, "approve")
        asyncio.get_event_loop().run_until_complete(_t())
    def test_respond(self):
        adv = AdvisorMode(enabled=True)
        adv.respond("p1", "reject")
        self.assertIn("p1", adv._decisions)
    def test_pending(self):
        adv = AdvisorMode()
        self.assertEqual(len(adv.get_pending()), 0)

class TestAgenticOrchestrator(unittest.TestCase):
    def test_register_phase(self):
        orch = AgenticOrchestrator()
        orch.register_phase("Test", "test_phase", None)
        self.assertEqual(len(orch._agents), 1)
    def test_run_empty(self):
        orch = AgenticOrchestrator()
        async def _t():
            result = await orch.run("test.com")
            self.assertEqual(result["target"], "test.com")
            self.assertEqual(result["total_findings"], 0)
        asyncio.get_event_loop().run_until_complete(_t())
    def test_run_with_phases(self):
        orch = AgenticOrchestrator()
        async def phase1(ctx):
            return {"subdomains": ["a.test.com", "b.test.com"]}
        async def phase2(ctx):
            return {"findings": {"high": [{"type": "xss", "url": "a.test.com"}]}}
        orch.register_phase("Recon", "recon", phase1)
        orch.register_phase("Scan", "scan", phase2)
        async def _t():
            result = await orch.run("test.com")
            self.assertEqual(result["total_findings"], 1)
            self.assertEqual(len(orch.context.subdomains), 2)
        asyncio.get_event_loop().run_until_complete(_t())
    def test_skip_condition(self):
        orch = AgenticOrchestrator()
        async def noop(ctx): return {}
        orch.register_phase("Skip", "skip_me", noop,
            skip_conditions=[lambda ctx: True])
        async def _t():
            result = await orch.run("test.com")
            self.assertIn("skip_me", result["skipped"])
        asyncio.get_event_loop().run_until_complete(_t())
    def test_stop(self):
        orch = AgenticOrchestrator()
        orch.stop()
        self.assertFalse(orch._running)
    def test_get_status(self):
        orch = AgenticOrchestrator()
        s = orch.get_status()
        self.assertIn("running", s)
        self.assertIn("agents", s)

# ═══════════════════ API Tokens ═══════════════════
from dashboard.api_tokens import APITokenManager, WebhookManager, TOKEN_PERMISSIONS

class TestAPITokenManager(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.tm = APITokenManager(self.tmpdir / "tokens.db")
    def tearDown(self):
        self.tm.close(); shutil.rmtree(self.tmpdir, True)
    def test_create_token(self):
        result = self.tm.create_token("Test", ["read"])
        self.assertTrue(result["token"].startswith("nxs_"))
        self.assertEqual(result["name"], "Test")
    def test_verify_valid(self):
        result = self.tm.create_token("CI", ["scan"])
        info = self.tm.verify_token(result["token"])
        self.assertIsNotNone(info)
        self.assertEqual(info["name"], "CI")
    def test_verify_invalid(self):
        self.assertIsNone(self.tm.verify_token("nxs_fake_token"))
    def test_permissions(self):
        result = self.tm.create_token("Read", ["read"])
        info = self.tm.verify_token(result["token"])
        self.assertTrue(self.tm.has_permission(info, "findings_view"))
        self.assertFalse(self.tm.has_permission(info, "scan_start"))
    def test_admin_permission(self):
        result = self.tm.create_token("Admin", ["admin"])
        info = self.tm.verify_token(result["token"])
        self.assertTrue(self.tm.has_permission(info, "anything"))
    def test_revoke(self):
        result = self.tm.create_token("Temp", ["read"])
        self.tm.revoke_token(1)
        self.assertIsNone(self.tm.verify_token(result["token"]))
    def test_list_tokens(self):
        self.tm.create_token("A", ["read"])
        self.tm.create_token("B", ["scan"])
        tokens = self.tm.list_tokens()
        self.assertEqual(len(tokens), 2)

class TestWebhookManager(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.wm = WebhookManager(self.tmpdir / "webhooks.db")
    def tearDown(self):
        self.wm.close(); shutil.rmtree(self.tmpdir, True)
    def test_create_webhook(self):
        result = self.wm.create_webhook("Slack", "https://hooks.slack.com/xxx", ["scan.complete"])
        self.assertEqual(result["name"], "Slack")
        self.assertTrue(result["secret"])
    def test_list_webhooks(self):
        self.wm.create_webhook("A", "https://a.com", ["*"])
        self.assertEqual(len(self.wm.list_webhooks()), 1)
    def test_delete_webhook(self):
        self.wm.create_webhook("Del", "https://del.com")
        self.wm.delete_webhook(1)
        self.assertEqual(len(self.wm.list_webhooks()), 0)

# ═══════════════════ Knowledge Graph ═══════════════════
from memory.knowledge_graph import KnowledgeGraph

class TestKnowledgeGraph(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.kg = KnowledgeGraph(self.tmpdir / "kg.db")
    def tearDown(self):
        self.kg.close(); shutil.rmtree(self.tmpdir, True)
    def test_add_node(self):
        self.assertTrue(self.kg.add_node("target", "test.com"))
    def test_add_edge(self):
        self.kg.add_node("target", "test.com")
        self.kg.add_node("subdomain", "api.test.com")
        self.assertTrue(self.kg.add_edge("test.com", "api.test.com", "has_subdomain"))
    def test_get_neighbors(self):
        self.kg.add_node("target", "t.com")
        self.kg.add_node("subdomain", "a.t.com")
        self.kg.add_edge("t.com", "a.t.com", "has_subdomain")
        neighbors = self.kg.get_neighbors("t.com")
        self.assertEqual(len(neighbors), 1)
    def test_ingest_scan(self):
        self.kg.ingest_scan_results("target.com", {
            "subdomains": ["a.target.com"],
            "tech_stack": ["nginx"],
            "findings": {"high": [{"type": "xss", "url": "a.target.com", "tool": "dalfox"}]}
        })
        s = self.kg.stats()
        self.assertGreater(s["total_nodes"], 0)
        self.assertGreater(s["total_edges"], 0)
    def test_text_search(self):
        self.kg.add_node("target", "example.com", {"platform": "hackerone"})
        results = self.kg.text_search("example")
        self.assertGreater(len(results), 0)
    def test_attack_paths(self):
        self.kg.add_node("finding", "ssrf")
        self.kg.add_node("finding", "rce")
        self.kg.add_edge("ssrf", "rce", "chains_to")
        paths = self.kg.get_attack_paths("ssrf")
        self.assertGreater(len(paths), 0)
    def test_stats(self):
        self.kg.add_node("target", "t.com")
        s = self.kg.stats()
        self.assertEqual(s["total_nodes"], 1)

# ═══════════════════ Container Isolation ═══════════════════
from core.container_isolation import ContainerIsolation, TOOL_IMAGES

class TestContainerIsolation(unittest.TestCase):
    def test_direct_mode(self):
        iso = ContainerIsolation(mode="direct")
        async def _t():
            r = await iso.run_tool("echo", ["hello"])
            self.assertTrue(r.success)
            self.assertIn("hello", r.output)
            self.assertFalse(r.isolated)
        asyncio.get_event_loop().run_until_complete(_t())
    def test_tool_images_defined(self):
        self.assertIn("nuclei", TOOL_IMAGES)
        self.assertIn("subfinder", TOOL_IMAGES)
    def test_stats(self):
        iso = ContainerIsolation()
        s = iso.stats()
        self.assertEqual(s["mode"], "direct")
    def test_timeout(self):
        iso = ContainerIsolation(mode="direct")
        async def _t():
            r = await iso.run_tool("sleep", ["10"], timeout=1)
            self.assertFalse(r.success)
            self.assertIn("Timeout", r.error)
        asyncio.get_event_loop().run_until_complete(_t())

if __name__ == "__main__":
    unittest.main()
