"""Tests for core/errors.py — Error handling system."""
import asyncio
import unittest
from unittest.mock import MagicMock

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.errors import (
    NexusError, CriticalError, RecoverableError, TransientError,
    ToolError, APIError, RateLimitError, ScopeError, StorageError,
    ErrorSeverity, ErrorRecord, ErrorAggregator,
    get_error_aggregator, reset_error_aggregator,
    safe_async, safe_sync,
)


class TestErrorHierarchy(unittest.TestCase):
    """Test error class hierarchy and severity assignments."""

    def test_base_error(self):
        e = NexusError("test", "component", {"key": "val"})
        self.assertEqual(str(e), "test")
        self.assertEqual(e.component, "component")
        self.assertEqual(e.context, {"key": "val"})
        self.assertEqual(e.severity, ErrorSeverity.RECOVERABLE)

    def test_critical_error(self):
        e = CriticalError("critical fail", "scanner")
        self.assertEqual(e.severity, ErrorSeverity.CRITICAL)

    def test_recoverable_error(self):
        e = RecoverableError("will recover")
        self.assertEqual(e.severity, ErrorSeverity.RECOVERABLE)

    def test_transient_error(self):
        e = TransientError("timeout")
        self.assertEqual(e.severity, ErrorSeverity.TRANSIENT)

    def test_tool_error_is_recoverable(self):
        e = ToolError("nuclei failed")
        self.assertIsInstance(e, RecoverableError)

    def test_api_error_is_recoverable(self):
        e = APIError("groq 429")
        self.assertIsInstance(e, RecoverableError)

    def test_rate_limit_is_transient(self):
        e = RateLimitError("429")
        self.assertIsInstance(e, TransientError)

    def test_scope_error_is_critical(self):
        e = ScopeError("out of scope")
        self.assertIsInstance(e, CriticalError)

    def test_error_timestamp(self):
        e = NexusError("test")
        self.assertGreater(e.timestamp, 0)


class TestErrorRecord(unittest.TestCase):
    """Test ErrorRecord dataclass."""

    def test_to_dict(self):
        r = ErrorRecord(
            timestamp=123.0, severity="critical", component="scanner",
            message="fail", error_type="CriticalError",
            context={"url": "http://test.com"}, recovered=False,
        )
        d = r.to_dict()
        self.assertEqual(d["severity"], "critical")
        self.assertEqual(d["component"], "scanner")
        self.assertFalse(d["recovered"])


class TestErrorAggregator(unittest.TestCase):
    """Test ErrorAggregator collection and stats."""

    def setUp(self):
        self.agg = ErrorAggregator(max_errors=100)

    def test_record_sync(self):
        e = RecoverableError("test", "comp1")
        self.agg.record_sync(e, "comp1", recovered=True)
        self.assertEqual(self.agg.total_count, 1)

    def test_record_sync_critical(self):
        e = CriticalError("fatal", "scanner")
        self.agg.record_sync(e, "scanner")
        self.assertEqual(self.agg.critical_count, 1)

    def test_summary(self):
        self.agg.record_sync(CriticalError("c1"), "a")
        self.agg.record_sync(RecoverableError("r1"), "b")
        self.agg.record_sync(RecoverableError("r2"), "b")
        s = self.agg.summary()
        self.assertEqual(s["total_errors"], 3)
        self.assertEqual(s["critical_errors"], 1)
        self.assertIn("b", s["by_component"])

    def test_max_errors_cap(self):
        agg = ErrorAggregator(max_errors=5)
        for i in range(10):
            agg.record_sync(RecoverableError(f"err{i}"), "test")
        self.assertEqual(len(agg.get_all()), 5)
        self.assertEqual(agg.total_count, 10)  # counts all, stores 5

    def test_clear(self):
        self.agg.record_sync(RecoverableError("x"), "t")
        self.agg.clear()
        self.assertEqual(self.agg.total_count, 0)
        self.assertEqual(len(self.agg.get_all()), 0)

    def test_async_record(self):
        async def _test():
            e = TransientError("timeout")
            await self.agg.record(e, "net", recovered=True)
            self.assertEqual(self.agg.total_count, 1)
        asyncio.get_event_loop().run_until_complete(_test())


class TestSafeAsyncDecorator(unittest.TestCase):
    """Test @safe_async error handling decorator."""

    def test_success(self):
        @safe_async("test", default="fallback")
        async def ok_fn():
            return "success"
        result = asyncio.get_event_loop().run_until_complete(ok_fn())
        self.assertEqual(result, "success")

    def test_recoverable_returns_default(self):
        reset_error_aggregator()

        @safe_async("test", default="fallback", recoverable=True)
        async def fail_fn():
            raise ValueError("boom")
        result = asyncio.get_event_loop().run_until_complete(fail_fn())
        self.assertEqual(result, "fallback")

    def test_retry_on_transient(self):
        reset_error_aggregator()
        call_count = 0

        @safe_async("test", default="gave_up", retries=2, retry_delay=0.01)
        async def flaky_fn():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise TransientError("timeout")
            return "ok"
        result = asyncio.get_event_loop().run_until_complete(flaky_fn())
        self.assertEqual(result, "ok")
        self.assertEqual(call_count, 3)

    def test_exhausted_retries(self):
        reset_error_aggregator()

        @safe_async("test", default="gave_up", retries=1, retry_delay=0.01)
        async def always_fail():
            raise TransientError("always fails")
        result = asyncio.get_event_loop().run_until_complete(always_fail())
        self.assertEqual(result, "gave_up")


class TestSafeSyncDecorator(unittest.TestCase):
    """Test @safe_sync decorator."""

    def test_success(self):
        @safe_sync("test", default="fallback")
        def ok_fn():
            return "good"
        self.assertEqual(ok_fn(), "good")

    def test_error_returns_default(self):
        @safe_sync("test", default=42)
        def bad_fn():
            raise RuntimeError("crash")
        self.assertEqual(bad_fn(), 42)


if __name__ == "__main__":
    unittest.main()
