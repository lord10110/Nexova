"""Tests for core/rate_limiter.py — Adaptive rate limiting."""
import asyncio
import time
import unittest

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.rate_limiter import AdaptiveRateLimiter, CircuitState, DomainState


class TestDomainState(unittest.TestCase):
    """Test DomainState defaults."""

    def test_defaults(self):
        ds = DomainState(domain="example.com")
        self.assertEqual(ds.circuit, CircuitState.CLOSED)
        self.assertEqual(ds.consecutive_429s, 0)
        self.assertEqual(ds.total_requests, 0)


class TestRateLimiter(unittest.TestCase):
    """Test AdaptiveRateLimiter core logic."""

    def setUp(self):
        self.rl = AdaptiveRateLimiter(default_rps=100, max_concurrent=5, min_delay=0.001)

    def test_acquire_and_release(self):
        async def _test():
            ok = await self.rl.acquire("test.com")
            self.assertTrue(ok)
            self.rl.release()
        asyncio.get_event_loop().run_until_complete(_test())

    def test_record_success(self):
        async def _test():
            await self.rl.acquire("test.com")
            self.rl.record_response("test.com", 200)
            self.rl.release()
            state = self.rl._get_domain("test.com")
            self.assertEqual(state.total_requests, 1)
            self.assertEqual(state.total_429s, 0)
        asyncio.get_event_loop().run_until_complete(_test())

    def test_record_429(self):
        self.rl.record_response("test.com", 429)
        state = self.rl._get_domain("test.com")
        self.assertEqual(state.consecutive_429s, 1)
        self.assertEqual(state.total_429s, 1)
        self.assertGreater(state.backoff_until, 0)

    def test_rate_limit_reduces_window(self):
        state = self.rl._get_domain("test.com")
        original_limit = state.max_per_window
        self.rl.record_response("test.com", 429)
        self.assertLess(state.max_per_window, original_limit)

    def test_circuit_opens_after_consecutive_429s(self):
        for _ in range(6):
            self.rl.record_response("bad.com", 429)
        state = self.rl._get_domain("bad.com")
        self.assertEqual(state.circuit, CircuitState.OPEN)

    def test_circuit_blocks_requests(self):
        async def _test():
            for _ in range(6):
                self.rl.record_response("blocked.com", 429)
            ok = await self.rl.acquire("blocked.com")
            self.assertFalse(ok)
        asyncio.get_event_loop().run_until_complete(_test())

    def test_success_recovers_from_429(self):
        self.rl.record_response("rec.com", 429)
        self.rl.record_response("rec.com", 429)
        state = self.rl._get_domain("rec.com")
        self.assertEqual(state.consecutive_429s, 2)
        self.rl.record_response("rec.com", 200)
        self.assertEqual(state.consecutive_429s, 1)

    def test_is_blocked(self):
        for _ in range(6):
            self.rl.record_response("x.com", 429)
        self.assertTrue(self.rl.is_blocked("x.com"))
        self.assertFalse(self.rl.is_blocked("y.com"))

    def test_domain_extraction(self):
        domain = self.rl._extract_domain("https://api.example.com:8080/path?q=1")
        self.assertEqual(domain, "api.example.com")

    def test_parse_retry_after_seconds(self):
        val = AdaptiveRateLimiter._parse_retry_after({"Retry-After": "30"})
        self.assertEqual(val, 30.0)

    def test_parse_retry_after_empty(self):
        val = AdaptiveRateLimiter._parse_retry_after({})
        self.assertEqual(val, 0.0)

    def test_stats(self):
        self.rl.record_response("a.com", 200)
        self.rl.record_response("b.com", 429)
        s = self.rl.stats()
        self.assertEqual(s["total_requests"], 0)  # acquire not called
        self.assertIn("a.com", s["domains"])

    def test_summary_line(self):
        line = self.rl.summary_line()
        self.assertIn("requests", line)

    def test_503_backoff(self):
        self.rl.record_response("over.com", 503)
        state = self.rl._get_domain("over.com")
        self.assertEqual(state.consecutive_errors, 1)
        self.assertGreater(state.backoff_until, 0)


class TestSlidingWindow(unittest.TestCase):
    """Test sliding window cleanup."""

    def test_clean_window(self):
        rl = AdaptiveRateLimiter(default_rps=100)
        state = rl._get_domain("test.com")
        state.request_times = [time.time() - 120, time.time() - 61, time.time() - 1]
        rl._clean_window(state)
        self.assertEqual(len(state.request_times), 1)  # only last one within 60s


if __name__ == "__main__":
    unittest.main()
