"""Tests for v4.5: tool health, anti-ban, hallucination guard, yaml templates, telemetry, MQ."""
import asyncio
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════════ Tool Health ═══════════════════════
from core.tool_health import ToolHealthGate, TOOL_REGISTRY, ToolStatus

class TestToolHealth(unittest.TestCase):
    def test_registry_not_empty(self):
        self.assertGreater(len(TOOL_REGISTRY), 15)
    def test_curl_required(self):
        self.assertTrue(TOOL_REGISTRY["curl"][2])  # required=True
    def test_run_preflight(self):
        gate = ToolHealthGate()
        async def _t():
            report = await gate.run_preflight()
            self.assertGreater(report.total, 0)
            self.assertIsInstance(report.tools, list)
        asyncio.get_event_loop().run_until_complete(_t())
    def test_disable_enable(self):
        gate = ToolHealthGate()
        gate.disable("amass")
        self.assertIn("amass", gate.get_disabled())
        gate.enable("amass")
        self.assertNotIn("amass", gate.get_disabled())
    def test_summary_line(self):
        gate = ToolHealthGate()
        self.assertIn("not checked", gate.summary_line())

# ═══════════════════════ Anti-Ban ═══════════════════════
from core.anti_ban import AntiBanProtection, PLATFORM_PROFILES

class TestAntiBan(unittest.TestCase):
    def test_profiles_exist(self):
        for p in ["hackerone", "intigriti", "bugcrowd", "self_hosted", "default"]:
            self.assertIn(p, PLATFORM_PROFILES)
    def test_configure_profile(self):
        ab = AntiBanProtection("hackerone")
        self.assertEqual(ab.profile["max_rps"], 0.5)
    def test_check_response_normal(self):
        ab = AntiBanProtection()
        self.assertFalse(ab.check_response(200, "OK"))
    def test_check_response_403_spike(self):
        ab = AntiBanProtection("default")
        for _ in range(15):
            ab.check_response(403, "Forbidden")
        self.assertTrue(ab.status.ban_suspected)
    def test_ban_indicator_in_body(self):
        ab = AntiBanProtection()
        ab.check_response(200, "please verify you are human")
        ab.check_response(200, "please verify you are human")
        ab.check_response(200, "please verify you are human")
        self.assertTrue(ab.status.ban_suspected)
    def test_emergency_stop(self):
        ab = AntiBanProtection()
        ab.emergency_stop()
        self.assertTrue(ab.status.emergency_stopped)
    def test_adjusted_rps(self):
        ab = AntiBanProtection()
        base = ab.get_adjusted_rps()
        ab.status.consecutive_403 = 5
        reduced = ab.get_adjusted_rps()
        self.assertLess(reduced, base)
    def test_reset(self):
        ab = AntiBanProtection()
        ab.emergency_stop()
        ab.reset()
        self.assertFalse(ab.status.emergency_stopped)

# ═══════════════════════ Hallucination Guard ═══════════════════════
from core.hallucination_guard import HallucinationGuard

class TestHallucinationGuard(unittest.TestCase):
    def test_empty_analysis(self):
        g = HallucinationGuard()
        r = g.validate_ai_output("", "evidence")
        self.assertEqual(r.confidence, 0.0)
    def test_grounded_analysis(self):
        g = HallucinationGuard()
        evidence = "HTTP/1.1 200 OK\naccess-control-allow-origin: https://evil.com"
        analysis = "The server reflects the Origin header in access-control-allow-origin, confirmed CORS misconfiguration"
        r = g.validate_ai_output(analysis, evidence, "cors")
        self.assertGreater(r.confidence, 0.5)
    def test_ungrounded_analysis(self):
        g = HallucinationGuard()
        evidence = "HTTP/1.1 200 OK\nContent-Type: text/html"
        analysis = "Critical SQL injection found with database dump. MySQL version 5.7.38 extracted."
        r = g.validate_ai_output(analysis, evidence, "sqli")
        self.assertLess(r.confidence, 0.7)  # Should be low-medium confidence
    def test_hallucination_pattern(self):
        g = HallucinationGuard()
        analysis = "Found at https://test.example.com running version 12.3.4.5 with CVE-2024-999999"
        r = g.validate_ai_output(analysis, "200 OK")
        self.assertLess(r.confidence, 0.8)
    def test_multi_model_consensus(self):
        g = HallucinationGuard()
        evidence = "access-control-allow-origin: *"
        analyses = {
            "groq": "CORS wildcard detected, confirmed misconfiguration in access-control-allow-origin",
            "gemini": "The access-control-allow-origin header is set to wildcard",
        }
        result = g.multi_model_consensus(analyses, evidence, threshold=2)
        self.assertTrue(result["consensus"])
    def test_stats(self):
        g = HallucinationGuard()
        g.validate_ai_output("test", "evidence")
        self.assertEqual(g.stats()["checked"], 1)

# ═══════════════════════ YAML Templates ═══════════════════════
from core.yaml_templates import YAMLTemplateEngine, _parse_yaml_simple, YAMLTemplate

class TestYAMLParser(unittest.TestCase):
    def test_simple_parse(self):
        yaml = "id: test-001\ninfo:\n  name: Test Template\n  severity: high"
        data = _parse_yaml_simple(yaml)
        self.assertEqual(data["id"], "test-001")
    def test_template_creation(self):
        data = {"id": "t1", "info": {"name": "Test", "severity": "critical"}, "requests": []}
        tpl = YAMLTemplate(data)
        self.assertEqual(tpl.id, "t1")
        self.assertEqual(tpl.severity, "critical")
    def test_engine_load_empty(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            engine = YAMLTemplateEngine(str(tmpdir / "templates"))
            count = engine.load_all()
            self.assertEqual(count, 0)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    def test_engine_load_template(self):
        tmpdir = Path(tempfile.mkdtemp())
        try:
            tdir = tmpdir / "templates"
            tdir.mkdir()
            (tdir / "test.yaml").write_text("id: test-check\ninfo:\n  name: Test\n  severity: low\nrequests:\n  method: GET\n  path: /test\n")
            engine = YAMLTemplateEngine(str(tdir))
            count = engine.load_all()
            self.assertEqual(count, 1)
            self.assertEqual(engine.templates[0].id, "test-check")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    def test_list_templates(self):
        engine = YAMLTemplateEngine("/nonexistent")
        self.assertEqual(engine.list_templates(), [])
    def test_summary(self):
        engine = YAMLTemplateEngine("/tmp/tpl")
        s = engine.summary()
        self.assertEqual(s["total"], 0)

# ═══════════════════════ AI Telemetry ═══════════════════════
from core.ai_telemetry import AITelemetry

class TestAITelemetry(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.tel = AITelemetry(self.tmpdir / "telemetry.db")
    def tearDown(self):
        self.tel.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)
    def test_record_finding(self):
        self.tel.record_finding("groq", "f1", "xss", "high", 0.0, "layer1")
        report = self.tel.get_roi_report()
        self.assertIn("groq", report["models"])
    def test_validation_tracking(self):
        self.tel.record_finding("groq", "f1", "xss", "high")
        self.tel.record_validation("f1", True)
        report = self.tel.get_roi_report()
        self.assertEqual(report["models"]["groq"]["validated"], 1)
    def test_acceptance_tracking(self):
        self.tel.record_finding("claude", "f2", "ssrf", "critical", 0.05)
        self.tel.record_validation("f2", True)
        self.tel.record_submission("f2")
        self.tel.record_acceptance("f2", 500.0)
        report = self.tel.get_roi_report()
        self.assertEqual(report["models"]["claude"]["accepted"], 1)
        self.assertEqual(report["models"]["claude"]["total_bounty_usd"], 500.0)
    def test_roi_calculation(self):
        self.tel.record_finding("groq", "f1", "xss", "high", 0.0)
        self.tel.record_acceptance("f1", 100.0)
        self.tel.record_finding("claude", "f2", "ssrf", "critical", 0.05)
        self.tel.record_acceptance("f2", 500.0)
        report = self.tel.get_roi_report()
        self.assertGreater(report["totals"]["total_bounty"], 0)
    def test_model_comparison(self):
        self.tel.record_finding("groq", "f1", "xss", "high")
        self.tel.record_finding("claude", "f2", "ssrf", "critical")
        comp = self.tel.get_model_comparison()
        self.assertEqual(len(comp), 2)
    def test_call_recording(self):
        self.tel.record_model_call("groq", "classify", 0.0, 100, 50, 200.0)
        report = self.tel.get_roi_report()
        self.assertIn("groq", report["call_stats"])

# ═══════════════════════ Message Queue ═══════════════════════
from core.message_queue import MessageQueue, InMemoryQueue, Channels

class TestMessageQueue(unittest.TestCase):
    def test_inmemory_pubsub(self):
        async def _t():
            mq = MessageQueue()
            received = []
            async def consumer():
                async for msg in mq.subscribe("test.*"):
                    received.append(msg)
                    if len(received) >= 2: break
            task = asyncio.ensure_future(consumer())
            await asyncio.sleep(0.05)
            await mq.publish("test.a", {"x": 1})
            await mq.publish("test.b", {"x": 2})
            await asyncio.wait_for(task, timeout=2)
            self.assertEqual(len(received), 2)
        asyncio.get_event_loop().run_until_complete(_t())
    def test_backend_default(self):
        mq = MessageQueue()
        self.assertEqual(mq.backend, "memory")
    def test_channels_defined(self):
        self.assertTrue(hasattr(Channels, 'SCAN_START'))
        self.assertTrue(hasattr(Channels, 'AI_REQUEST'))
    def test_history(self):
        async def _t():
            mq = MessageQueue()
            await mq.publish("ch1", "data1")
            h = mq.history()
            self.assertEqual(len(h), 1)
        asyncio.get_event_loop().run_until_complete(_t())

if __name__ == "__main__":
    unittest.main()
