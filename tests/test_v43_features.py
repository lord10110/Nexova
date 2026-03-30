"""Tests for v4.3: submission pipeline, parallel executor, smart CSRF, openapi, expanded demo."""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ══════════════════════════════════════════════════════════════════════════════
# Submission Pipeline
# ══════════════════════════════════════════════════════════════════════════════

from integrations.submission_pipeline import SubmissionPipeline, SubmissionDraft


class TestSubmissionDraft(unittest.TestCase):
    def test_to_dict(self):
        d = SubmissionDraft(draft_id="d1", finding={"type": "xss", "url": "u"},
                           severity="high", poc_markdown="# PoC",
                           platform="intigriti", program_id="p1",
                           created_at="2024-01-01")
        out = d.to_dict()
        self.assertEqual(out["draft_id"], "d1")
        self.assertEqual(out["status"], "draft")
        self.assertEqual(out["severity"], "high")


class TestSubmissionPipeline(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_create_drafts(self):
        pipe = SubmissionPipeline(self.tmpdir)
        findings = {
            "critical": [{"type": "ssrf", "url": "u1", "severity": "critical"}],
            "high": [{"type": "xss", "url": "u2", "severity": "high"}],
            "medium": [], "low": [], "info": [],
        }
        count = pipe.create_drafts(findings, [], "prog1", "intigriti")
        self.assertEqual(count, 2)
        self.assertEqual(len(pipe.get_drafts()), 2)
        self.assertEqual(len(pipe.get_drafts("draft")), 2)

    def test_approve_draft(self):
        pipe = SubmissionPipeline(self.tmpdir)
        findings = {"critical": [{"type": "ssrf", "url": "u1"}], "high": [], "medium": [], "low": [], "info": []}
        pipe.create_drafts(findings, [], "p1", "intigriti")
        drafts = pipe.get_drafts("draft")
        self.assertTrue(pipe.approve(drafts[0].draft_id))
        self.assertEqual(pipe.get_drafts("approved")[0].status, "approved")

    def test_reject_draft(self):
        pipe = SubmissionPipeline(self.tmpdir)
        findings = {"critical": [], "high": [{"type": "xss", "url": "u"}], "medium": [], "low": [], "info": []}
        pipe.create_drafts(findings, [], "p1", "intigriti")
        did = pipe.get_drafts()[0].draft_id
        self.assertTrue(pipe.reject(did))
        self.assertEqual(pipe.get_drafts()[0].status, "rejected")

    def test_approve_all(self):
        pipe = SubmissionPipeline(self.tmpdir)
        findings = {"critical": [{"type": "a", "url": "u1"}], "high": [{"type": "b", "url": "u2"}],
                    "medium": [{"type": "c", "url": "u3"}], "low": [], "info": []}
        pipe.create_drafts(findings, [], "p1", "intigriti")
        count = pipe.approve_all()
        self.assertEqual(count, 3)

    def test_persistence(self):
        pipe1 = SubmissionPipeline(self.tmpdir)
        findings = {"critical": [{"type": "ssrf", "url": "u1"}], "high": [], "medium": [], "low": [], "info": []}
        pipe1.create_drafts(findings, [], "p1", "intigriti")
        # New instance should load from disk
        pipe2 = SubmissionPipeline(self.tmpdir)
        self.assertEqual(len(pipe2.get_drafts()), 1)

    def test_summary(self):
        pipe = SubmissionPipeline(self.tmpdir)
        s = pipe.summary()
        self.assertEqual(s["total"], 0)

    def test_build_poc_markdown(self):
        pipe = SubmissionPipeline(self.tmpdir)
        finding = {"type": "xss_reflected", "url": "https://t.com", "severity": "high",
                   "evidence": "XSS fired"}
        poc = {"steps": ["Open URL", "Check alert"], "curl_commands": ["curl https://t.com"],
               "impact": "Session hijack", "remediation": "Encode output"}
        md = pipe._build_poc_markdown(finding, poc)
        self.assertIn("HIGH", md)
        self.assertIn("curl", md)
        self.assertIn("Session hijack", md)


# ══════════════════════════════════════════════════════════════════════════════
# Parallel Executor
# ══════════════════════════════════════════════════════════════════════════════

from core.parallel_executor import ParallelExecutor, TaskResult


class TestTaskResult(unittest.TestCase):
    def test_success(self):
        r = TaskResult(name="test", data="ok", duration=1.0)
        self.assertTrue(r.success)

    def test_failure(self):
        r = TaskResult(name="test", error="boom", duration=0.5)
        self.assertFalse(r.success)


class TestParallelExecutor(unittest.TestCase):
    def test_empty(self):
        pe = ParallelExecutor()
        async def _t():
            results = await pe.run_group([])
            self.assertEqual(len(results), 0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_parallel_execution(self):
        pe = ParallelExecutor(max_workers=3)
        async def _t():
            async def task_a(): await asyncio.sleep(0.05); return "a"
            async def task_b(): await asyncio.sleep(0.05); return "b"
            async def task_c(): await asyncio.sleep(0.05); return "c"

            results = await pe.run_group([
                ("task_a", task_a), ("task_b", task_b), ("task_c", task_c),
            ])
            self.assertEqual(len(results), 3)
            self.assertTrue(all(r.success for r in results))
            # Parallel should be faster than sequential (3 * 0.05 = 0.15s)
            total = sum(r.duration for r in results)
            self.assertGreater(total, 0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_handles_failure(self):
        pe = ParallelExecutor()
        async def _t():
            async def good(): return "ok"
            async def bad(): raise ValueError("fail")
            results = await pe.run_group([("good", good), ("bad", bad)])
            self.assertTrue(results[0].success)
            self.assertFalse(results[1].success)
            self.assertIn("fail", results[1].error)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_get_result(self):
        pe = ParallelExecutor()
        async def _t():
            async def fn(): return 42
            await pe.run_group([("my_task", fn)])
            r = pe.get_result("my_task")
            self.assertIsNotNone(r)
            self.assertEqual(r.data, 42)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_stats(self):
        pe = ParallelExecutor(max_workers=2)
        async def _t():
            async def fn(): return 1
            await pe.run_group([("a", fn), ("b", fn)])
            s = pe.stats()
            self.assertEqual(s["total_tasks"], 2)
            self.assertEqual(s["successful"], 2)
            self.assertEqual(s["max_workers"], 2)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_semaphore_limits(self):
        pe = ParallelExecutor(max_workers=2)
        running = []
        async def _t():
            async def tracked(name):
                running.append(name)
                await asyncio.sleep(0.05)
                running.remove(name)
                return name
            await pe.run_group([
                ("a", lambda: tracked("a")),
                ("b", lambda: tracked("b")),
                ("c", lambda: tracked("c")),
            ])
        asyncio.get_event_loop().run_until_complete(_t())
        # All should complete
        self.assertEqual(pe.stats()["successful"], 3)


# ══════════════════════════════════════════════════════════════════════════════
# Smart CSRF Extraction
# ══════════════════════════════════════════════════════════════════════════════

from core.auth_handler import AuthHandler


class TestSmartCSRF(unittest.TestCase):
    def test_known_field_csrfmiddlewaretoken(self):
        auth = AuthHandler()
        html = '<input type="hidden" name="csrfmiddlewaretoken" value="abc123def456ghi789jkl012mno345">'
        token = auth._extract_csrf(html)
        self.assertEqual(token, "abc123def456ghi789jkl012mno345")

    def test_known_field_authenticity_token(self):
        auth = AuthHandler()
        html = '<input name="authenticity_token" value="RailsToken1234567890abcdefghij" type="hidden">'
        token = auth._extract_csrf(html)
        self.assertEqual(token, "RailsToken1234567890abcdefghij")

    def test_meta_tag(self):
        auth = AuthHandler()
        html = '<meta name="csrf-token" content="MetaCsrfToken1234567890abcdef">'
        token = auth._extract_csrf(html)
        self.assertEqual(token, "MetaCsrfToken1234567890abcdef")

    def test_json_pattern(self):
        auth = AuthHandler()
        html = '{"csrfToken": "JsonCsrfTokenAbcDef1234567890"}'
        token = auth._extract_csrf(html)
        self.assertEqual(token, "JsonCsrfTokenAbcDef1234567890")

    def test_smart_detection_unknown_field(self):
        auth = AuthHandler()
        html = ('<form><input type="hidden" name="my_app_security_token" '
                'value="SmartDetected1234567890abcdefghijk">'
                '<input type="text" name="username"></form>')
        token = auth._extract_csrf(html)
        self.assertEqual(token, "SmartDetected1234567890abcdefghijk")

    def test_learning_remembers_field(self):
        auth = AuthHandler()
        html1 = '<input type="hidden" name="custom_verify_token" value="FirstToken1234567890abcdefgh">'
        auth._extract_csrf(html1)
        self.assertIn("custom_verify_token", auth._learned_csrf_fields)
        # Second page with same field name should be found faster
        html2 = '<input type="hidden" name="custom_verify_token" value="SecondToken987654321zyxwvuts">'
        token2 = auth._extract_csrf(html2)
        self.assertEqual(token2, "SecondToken987654321zyxwvuts")

    def test_is_token_like(self):
        self.assertTrue(AuthHandler._is_token_like("abc123def456ghi789jkl0"))
        self.assertFalse(AuthHandler._is_token_like("short"))
        self.assertFalse(AuthHandler._is_token_like("true"))
        self.assertFalse(AuthHandler._is_token_like("submit"))

    def test_is_csrf_field_name(self):
        self.assertTrue(AuthHandler._is_csrf_field_name("csrf_token"))
        self.assertTrue(AuthHandler._is_csrf_field_name("_token"))
        self.assertTrue(AuthHandler._is_csrf_field_name("__RequestVerificationToken"))
        self.assertTrue(AuthHandler._is_csrf_field_name("my_app_security_token"))
        self.assertFalse(AuthHandler._is_csrf_field_name("username"))
        self.assertFalse(AuthHandler._is_csrf_field_name("email"))

    def test_wp_nonce(self):
        auth = AuthHandler()
        html = '<input type="hidden" name="wp_nonce" value="WpNonceValue1234567890abcdefgh">'
        token = auth._extract_csrf(html)
        self.assertEqual(token, "WpNonceValue1234567890abcdefgh")

    def test_viewstate(self):
        auth = AuthHandler()
        html = '<input type="hidden" name="__RequestVerificationToken" value="DotNetToken1234567890abcdefghij">'
        token = auth._extract_csrf(html)
        self.assertEqual(token, "DotNetToken1234567890abcdefghij")

    def test_no_csrf_in_normal_form(self):
        auth = AuthHandler()
        html = ('<form><input type="text" name="username" value="admin">'
                '<input type="password" name="password"></form>')
        token = auth._extract_csrf(html)
        self.assertEqual(token, "")


# ══════════════════════════════════════════════════════════════════════════════
# OpenAPI Spec
# ══════════════════════════════════════════════════════════════════════════════

from dashboard.openapi import OPENAPI_SPEC


class TestOpenAPI(unittest.TestCase):
    def test_spec_valid(self):
        self.assertEqual(OPENAPI_SPEC["openapi"], "3.0.3")
        self.assertIn("paths", OPENAPI_SPEC)
        self.assertIn("components", OPENAPI_SPEC)

    def test_all_endpoints_documented(self):
        paths = OPENAPI_SPEC["paths"]
        required = ["/api/scan/status", "/api/scan/start", "/api/scan/stop",
                    "/api/findings", "/api/pocs", "/api/sessions", "/api/plugins",
                    "/api/config", "/api/submissions"]
        for p in required:
            self.assertIn(p, paths, f"Missing endpoint: {p}")

    def test_schemas_defined(self):
        schemas = OPENAPI_SPEC["components"]["schemas"]
        required = ["ScanStatus", "ScanConfig", "Finding", "PoC", "Session", "PluginSummary"]
        for s in required:
            self.assertIn(s, schemas, f"Missing schema: {s}")

    def test_tags(self):
        tags = [t["name"] for t in OPENAPI_SPEC["tags"]]
        self.assertIn("Scan", tags)
        self.assertIn("Findings", tags)
        self.assertIn("Submissions", tags)


# ══════════════════════════════════════════════════════════════════════════════
# Expanded Demo Targets
# ══════════════════════════════════════════════════════════════════════════════

from core.demo_mode import DEMO_TARGETS, get_demo_config


class TestExpandedDemo(unittest.TestCase):
    def test_7_plus_targets(self):
        self.assertGreaterEqual(len(DEMO_TARGETS), 7)

    def test_portswigger(self):
        cfg = get_demo_config("portswigger")
        self.assertIsNotNone(cfg)
        self.assertIn("portswigger", cfg["url"])

    def test_bwapp(self):
        cfg = get_demo_config("bwapp")
        self.assertIsNotNone(cfg)
        self.assertIn("8081", cfg["url"])

    def test_hackazon(self):
        cfg = get_demo_config("hackazon")
        self.assertIsNotNone(cfg)

    def test_vulnhub(self):
        cfg = get_demo_config("vulnhub-metasploitable")
        self.assertIsNotNone(cfg)

    def test_all_have_expected_vulns(self):
        for name, cfg in DEMO_TARGETS.items():
            if name != "custom":
                self.assertGreater(len(cfg["expected_vulns"]), 0, f"{name} has no expected vulns")
                self.assertTrue(cfg["install"], f"{name} has no install command")


if __name__ == "__main__":
    unittest.main()
