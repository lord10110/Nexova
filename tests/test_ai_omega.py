"""Tests for agents/ai_omega.py — 3-Layer AI Engine.

Mocks aiohttp so tests run in ANY environment (CI, Docker, bare metal).
"""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ── Mock aiohttp BEFORE importing ai_omega ────────────────────────────────────
# This ensures tests work even without aiohttp installed.

_mock_aiohttp = types.ModuleType("aiohttp")

class _MockClientTimeout:
    def __init__(self, total=30):
        self.total = total

class _MockResponse:
    def __init__(self, status=200, data=None):
        self.status = status
        self._data = data or {}
    async def json(self):
        return self._data
    async def text(self):
        return json.dumps(self._data)
    async def __aenter__(self):
        return self
    async def __aexit__(self, *a):
        pass

class _MockSession:
    def __init__(self, response=None):
        self._resp = response or _MockResponse()
    def post(self, *a, **kw):
        return self._resp
    def get(self, *a, **kw):
        return self._resp
    async def __aenter__(self):
        return self
    async def __aexit__(self, *a):
        pass

class _MockClientSession:
    _response = _MockResponse()
    def __init__(self, *a, **kw):
        pass
    def post(self, *a, **kw):
        return self._response
    async def __aenter__(self):
        return self
    async def __aexit__(self, *a):
        pass

_mock_aiohttp.ClientTimeout = _MockClientTimeout
_mock_aiohttp.ClientSession = _MockClientSession

if "aiohttp" not in sys.modules:
    sys.modules["aiohttp"] = _mock_aiohttp

# Now import safely
from agents.ai_omega import OmegaAIEngine, CostTracker, SimpleMemory


class TestCostTracker(unittest.TestCase):
    """Test cost tracking and budget enforcement."""

    def test_initial_state(self):
        ct = CostTracker(daily_budget_usd=10.0)
        self.assertTrue(ct.can_spend(5.0))
        self.assertTrue(ct.can_spend(10.0))
        self.assertFalse(ct.can_spend(10.01))

    def test_record_paid_model(self):
        ct = CostTracker(daily_budget_usd=1.0)
        ct.record("claude-opus-4-20250514", 10000, 5000)
        s = ct.summary()
        self.assertGreater(s["daily_spent_usd"], 0)
        self.assertIn("claude-opus-4-20250514", s["by_model"])

    def test_free_model_no_cost(self):
        ct = CostTracker(daily_budget_usd=10.0)
        ct.record("llama-3.3-70b-versatile", 1000, 500)
        s = ct.summary()
        self.assertEqual(s["daily_spent_usd"], 0)

    def test_budget_enforcement(self):
        ct = CostTracker(daily_budget_usd=0.001)
        ct.record("claude-sonnet-4-20250514", 100000, 50000)
        self.assertFalse(ct.can_spend(0.001))

    def test_summary_fields(self):
        ct = CostTracker()
        s = ct.summary()
        self.assertIn("daily_spent_usd", s)
        self.assertIn("daily_budget_usd", s)
        self.assertIn("remaining_usd", s)
        self.assertIn("by_model", s)

    def test_haiku_cost(self):
        ct = CostTracker(daily_budget_usd=10.0)
        ct.record("claude-haiku-4-5-20251001", 1000, 500)
        s = ct.summary()
        self.assertGreater(s["daily_spent_usd"], 0)
        # Haiku should be cheap
        self.assertLess(s["daily_spent_usd"], 0.01)

    def test_cost_log_file(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            ct = CostTracker(daily_budget_usd=10.0)
            ct.set_log_file(tmpdir / "cost.log")
            ct.record("claude-sonnet-4-20250514", 1000, 500)
            self.assertTrue((tmpdir / "cost.log").exists())
            content = (tmpdir / "cost.log").read_text()
            self.assertIn("claude-sonnet", content)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_multiple_models(self):
        ct = CostTracker(daily_budget_usd=100.0)
        ct.record("claude-haiku-4-5-20251001", 1000, 500)
        ct.record("claude-sonnet-4-20250514", 2000, 1000)
        ct.record("llama-3.3-70b-versatile", 5000, 2000)
        s = ct.summary()
        self.assertEqual(len(s["by_model"]), 3)


class TestSimpleMemory(unittest.TestCase):
    """Test JSON-file backed memory."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_add_and_count(self):
        mem = SimpleMemory(self.tmpdir)
        mem.add(documents=["doc1", "doc2"], ids=["id1", "id2"])
        self.assertEqual(mem.count(), 2)

    def test_add_with_metadata(self):
        mem = SimpleMemory(self.tmpdir)
        mem.add(documents=["doc1"], ids=["id1"],
                metadatas=[{"source": "groq", "timestamp": 100}])
        results = mem.query(query_texts=["anything"], n_results=1)
        self.assertEqual(results["metadatas"][0][0]["source"], "groq")

    def test_query_returns_recent(self):
        mem = SimpleMemory(self.tmpdir)
        mem.add(documents=["old analysis"], ids=["a1"],
                metadatas=[{"timestamp": 100}])
        mem.add(documents=["new analysis"], ids=["a2"],
                metadatas=[{"timestamp": 200}])
        results = mem.query(query_texts=["analysis"], n_results=1)
        # Should return the more recent one
        self.assertEqual(results["documents"][0][0], "new analysis")

    def test_persistence_across_instances(self):
        mem1 = SimpleMemory(self.tmpdir)
        mem1.add(documents=["persist_test"], ids=["p1"])
        mem2 = SimpleMemory(self.tmpdir)
        self.assertEqual(mem2.count(), 1)

    def test_empty_memory(self):
        mem = SimpleMemory(self.tmpdir)
        self.assertEqual(mem.count(), 0)
        results = mem.query(query_texts=["anything"], n_results=1)
        self.assertEqual(results["documents"], [[]])


class TestOmegaAIEngine(unittest.TestCase):
    """Test AI engine routing and heuristic fallbacks."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        # Clear API keys to test heuristic path
        for key in ["ANTHROPIC_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY"]:
            os.environ.pop(key, None)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_active_engine_no_keys(self):
        ai = OmegaAIEngine(self.tmpdir)
        self.assertEqual(ai.active_engine(), "omega_local")

    def test_active_engine_with_claude_key(self):
        os.environ["ANTHROPIC_API_KEY"] = "test_key"
        try:
            ai = OmegaAIEngine(self.tmpdir)
            self.assertEqual(ai.active_engine(), "omega_3layer")
        finally:
            del os.environ["ANTHROPIC_API_KEY"]

    def test_active_engine_with_groq_key(self):
        os.environ["GROQ_API_KEY"] = "test_key"
        try:
            ai = OmegaAIEngine(self.tmpdir)
            self.assertEqual(ai.active_engine(), "omega_fast+local")
        finally:
            del os.environ["GROQ_API_KEY"]

    def test_heuristic_classify(self):
        ai = OmegaAIEngine(self.tmpdir)
        result = ai._heuristic_classify({"type": "xss", "severity": "high"})
        self.assertEqual(result["source"], "heuristics")
        self.assertEqual(result["layer"], 0)
        self.assertIn("xss", result["analysis"])

    def test_heuristic_report(self):
        ai = OmegaAIEngine(self.tmpdir)
        result = ai._heuristic_report(
            {"critical": [{"type": "ssrf"}], "high": [], "medium": [], "low": [], "info": []},
            [], "test.com"
        )
        self.assertEqual(result["source"], "heuristics")
        self.assertIn("test.com", result["report"])

    def test_memory_stats(self):
        ai = OmegaAIEngine(self.tmpdir)
        stats = ai.memory_stats()
        self.assertIn("count", stats)
        self.assertEqual(stats["count"], 0)

    def test_cost_summary(self):
        ai = OmegaAIEngine(self.tmpdir, daily_budget=5.0)
        s = ai.cost_summary()
        self.assertEqual(s["daily_budget_usd"], 5.0)
        self.assertEqual(s["daily_spent_usd"], 0)

    def test_distill_and_retrieve(self):
        ai = OmegaAIEngine(self.tmpdir)
        finding = {"type": "xss", "url": "https://test.com", "severity": "high"}
        ai._distill(finding, "Real XSS vulnerability confirmed", "groq_l1")
        self.assertEqual(ai.memory.count(), 1)
        context = ai._retrieve_context(finding)
        self.assertIn("XSS", context)

    def test_distill_dedup(self):
        ai = OmegaAIEngine(self.tmpdir)
        finding = {"type": "xss", "url": "https://test.com"}
        ai._distill(finding, "Analysis 1", "groq")
        ai._distill(finding, "Analysis 2", "groq")
        # Same finding hash = same id = overwritten
        self.assertEqual(ai.memory.count(), 1)

    def test_stats(self):
        ai = OmegaAIEngine(self.tmpdir)
        s = ai.stats()
        self.assertEqual(s["layer1_calls"], 0)
        self.assertEqual(s["layer2_calls"], 0)
        self.assertEqual(s["layer3_calls"], 0)
        self.assertIn("cost", s)
        self.assertIn("active_engine", s)

    def test_build_classify_prompt(self):
        ai = OmegaAIEngine(self.tmpdir)
        prompt = ai._build_classify_prompt(
            {"type": "ssrf", "url": "https://t.com", "severity": "critical"},
            "ssrf"
        )
        self.assertIn("ssrf", prompt)
        self.assertIn("CVSS", prompt)

    def test_build_chain_prompt(self):
        ai = OmegaAIEngine(self.tmpdir)
        prompt = ai._build_chain_prompt(
            {"critical": [{"type": "ssrf"}], "high": [], "medium": [], "low": [], "info": []},
            [{"name": "SSRF→RCE", "hops": 2}]
        )
        self.assertIn("chain", prompt.lower())

    def test_analyze_heuristic_fallback(self):
        """Without API keys or Ollama, should fall to heuristics."""
        ai = OmegaAIEngine(self.tmpdir)
        async def _test():
            result = await ai.layer1_classify(
                {"type": "xss", "severity": "high"}, "xss"
            )
            self.assertEqual(result["source"], "heuristics")
        asyncio.get_event_loop().run_until_complete(_test())


class TestAPIRetry(unittest.TestCase):
    """Test _api_retry mechanism."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_retry_succeeds_on_third_attempt(self):
        ai = OmegaAIEngine(self.tmpdir)
        call_count = 0

        async def flaky():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise Exception("Groq 429: rate limited")
            return "success"

        async def _test():
            result = await ai._api_retry(flaky, retries=2, base_delay=0.01)
            self.assertEqual(result, "success")
            self.assertEqual(call_count, 3)

        asyncio.get_event_loop().run_until_complete(_test())

    def test_no_retry_on_non_transient(self):
        ai = OmegaAIEngine(self.tmpdir)
        call_count = 0

        async def auth_fail():
            nonlocal call_count
            call_count += 1
            raise Exception("Invalid API key")

        async def _test():
            with self.assertRaises(Exception):
                await ai._api_retry(auth_fail, retries=2, base_delay=0.01)
            self.assertEqual(call_count, 1)

        asyncio.get_event_loop().run_until_complete(_test())

    def test_retry_on_timeout(self):
        ai = OmegaAIEngine(self.tmpdir)
        call_count = 0

        async def timeout_fn():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise Exception("timeout error occurred")
            return "recovered"

        async def _test():
            result = await ai._api_retry(timeout_fn, retries=2, base_delay=0.01)
            self.assertEqual(result, "recovered")
            self.assertEqual(call_count, 2)

        asyncio.get_event_loop().run_until_complete(_test())

    def test_retry_on_500(self):
        ai = OmegaAIEngine(self.tmpdir)
        call_count = 0

        async def server_error():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise Exception("Gemini 500: internal error")
            return "ok"

        async def _test():
            result = await ai._api_retry(server_error, retries=2, base_delay=0.01)
            self.assertEqual(result, "ok")

        asyncio.get_event_loop().run_until_complete(_test())

    def test_all_retries_exhausted(self):
        ai = OmegaAIEngine(self.tmpdir)

        async def always_429():
            raise Exception("429 rate limited")

        async def _test():
            with self.assertRaises(Exception):
                await ai._api_retry(always_429, retries=2, base_delay=0.01)

        asyncio.get_event_loop().run_until_complete(_test())


if __name__ == "__main__":
    unittest.main()
