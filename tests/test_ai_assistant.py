"""Tests for AI Assistant."""
import asyncio, os, shutil, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agents.ai_assistant import AIAssistant, SYSTEM_PROMPT

class TestAIAssistantLimits(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.assistant = AIAssistant(db_path=self.tmpdir / "asst.db")
    def tearDown(self):
        self.assistant.close(); shutil.rmtree(self.tmpdir, True)

    def test_free_limit(self):
        limit = self.assistant.check_limit(1, "free")
        self.assertEqual(limit["limit"], 10)
        self.assertTrue(limit["allowed"])

    def test_pro_unlimited(self):
        limit = self.assistant.check_limit(1, "pro")
        self.assertGreater(limit["limit"], 9999)

    def test_usage_tracking(self):
        self.assistant._increment_usage(1)
        self.assistant._increment_usage(1)
        limit = self.assistant.check_limit(1, "free")
        self.assertEqual(limit["used"], 2)
        self.assertEqual(limit["remaining"], 8)

class TestAIAssistantChat(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        # Create corpus for context
        try:
            from memory.knowledge_corpus import KnowledgeCorpus
            self.corpus = KnowledgeCorpus(self.tmpdir / "corpus.db")
        except:
            self.corpus = None
        self.assistant = AIAssistant(self.corpus, self.tmpdir / "asst.db")
    def tearDown(self):
        self.assistant.close()
        if self.corpus: self.corpus.close()
        shutil.rmtree(self.tmpdir, True)

    def test_fallback_response(self):
        """Without API keys, should get offline corpus response."""
        async def _t():
            result = await self.assistant.chat(1, "How do I detect SQL injection?")
            self.assertIn("response", result)
            self.assertGreater(len(result["response"]), 20)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_fallback_with_corpus(self):
        """Corpus keyword detection should return relevant info."""
        async def _t():
            result = await self.assistant.chat(1, "Tell me about XSS attacks")
            if self.corpus:
                resp = result["response"].upper()
                self.assertTrue("XSS" in resp or "CROSS-SITE" in resp)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_history_saved(self):
        async def _t():
            await self.assistant.chat(1, "test message")
            history = self.assistant.get_history(1)
            self.assertGreater(len(history), 0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_clear_history(self):
        async def _t():
            await self.assistant.chat(1, "test")
            self.assistant.clear_history(1)
            history = self.assistant.get_history(1)
            self.assertEqual(len(history), 0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_limit_enforced(self):
        """Free tier should block after 10 messages."""
        async def _t():
            for i in range(11):
                self.assistant._increment_usage(99)
            result = await self.assistant.chat(99, "test", tier="free")
            self.assertTrue(result.get("limited", False))
        asyncio.get_event_loop().run_until_complete(_t())

    def test_scan_context_injection(self):
        async def _t():
            ctx = {"target": "test.com", "status": "running",
                   "findings": {"high": [{"type": "xss"}]},
                   "tech_stack": ["nginx"], "current_phase": "nuclei"}
            result = await self.assistant.chat(1, "What should I check next?", ctx)
            self.assertIn("response", result)
        asyncio.get_event_loop().run_until_complete(_t())

class TestSystemPrompt(unittest.TestCase):
    def test_has_security_context(self):
        self.assertIn("cybersecurity", SYSTEM_PROMPT.lower())
        self.assertIn("bug bounty", SYSTEM_PROMPT.lower())
        self.assertIn("OWASP", SYSTEM_PROMPT)

if __name__ == "__main__":
    unittest.main()
