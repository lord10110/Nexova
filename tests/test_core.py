"""
GetNexova Test Suite
=====================
Unit and integration tests for core modules.
Run with: pytest tests/ -v
"""

import json
import pytest
import asyncio
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

# ─── Test Configuration ──────────────────────────────────────────────

class TestConfig:
    """Test GetNexovaConfig."""

    def test_default_config(self):
        from core.config import GetNexovaConfig
        config = GetNexovaConfig()
        assert config.scan.mode == "standard"
        assert config.llm.max_cost_per_run == 5.0
        assert len(config.llm.free_models) >= 2

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("NEXOVA_MODE", "deep")
        monkeypatch.setenv("MAX_COST_PER_RUN", "10.0")
        from core.config import GetNexovaConfig
        config = GetNexovaConfig()
        assert config.scan.mode == "deep"
        assert config.llm.max_cost_per_run == 10.0

    def test_config_to_dict(self):
        from core.config import GetNexovaConfig
        config = GetNexovaConfig()
        d = config.to_dict()
        assert "llm" in d
        assert "scan" in d
        assert "docker" in d


# ─── Test Scope Enforcer ─────────────────────────────────────────────

class TestScopeEnforcer:
    """Test scope enforcement."""

    def test_domain_in_scope(self):
        from core.scope import ScopeEnforcer, ProgramScope
        scope = ProgramScope(program_name="test")
        scope.add_domain("example.com")
        scope.add_domain("*.example.com")
        enforcer = ScopeEnforcer(scope)

        assert enforcer.is_in_scope("example.com")
        assert enforcer.is_in_scope("sub.example.com")
        assert enforcer.is_in_scope("deep.sub.example.com")
        assert not enforcer.is_in_scope("other.com")

    def test_domain_excluded(self):
        from core.scope import ScopeEnforcer, ProgramScope
        scope = ProgramScope(program_name="test")
        scope.add_domain("*.example.com")
        scope.add_domain("staging.example.com", include=False)
        enforcer = ScopeEnforcer(scope)

        assert enforcer.is_in_scope("app.example.com")
        assert not enforcer.is_in_scope("staging.example.com")

    def test_url_scope(self):
        from core.scope import ScopeEnforcer, ProgramScope
        scope = ProgramScope(program_name="test")
        scope.add_domain("example.com")
        enforcer = ScopeEnforcer(scope)

        assert enforcer.is_in_scope("https://example.com/path")
        assert not enforcer.is_in_scope("https://other.com/path")

    def test_strict_mode(self):
        from core.scope import ScopeEnforcer, ProgramScope
        scope = ProgramScope(program_name="test")
        scope.add_domain("example.com")

        strict = ScopeEnforcer(scope, strict=True)
        assert not strict.is_in_scope("unknown.com")

        relaxed = ScopeEnforcer(scope, strict=False)
        assert relaxed.is_in_scope("unknown.com")

    def test_validate_targets(self):
        from core.scope import ScopeEnforcer, ProgramScope
        scope = ProgramScope(program_name="test")
        scope.add_domain("*.example.com")
        enforcer = ScopeEnforcer(scope)

        valid, invalid = enforcer.validate_targets([
            "app.example.com",
            "api.example.com",
            "evil.com",
        ])
        assert len(valid) == 2
        assert len(invalid) == 1


# ─── Test Tool Health ────────────────────────────────────────────────

class TestToolHealth:
    """Test tool health checks."""

    def test_health_report_structure(self):
        from core.tool_health import HealthReport
        report = HealthReport()
        assert report.healthy
        assert report.available == {}
        assert report.missing == {}

    def test_is_tool_available(self):
        from core.tool_health import is_tool_available
        # curl should be available on most systems
        # This is an integration test
        result = is_tool_available("python3")
        assert isinstance(result, bool)

    def test_health_summary(self):
        from core.tool_health import HealthReport
        report = HealthReport()
        report.available["curl"] = "7.88.0"
        summary = report.summary()
        assert "Available:   1" in summary


# ─── Test Cost Tracker ───────────────────────────────────────────────

class TestCostTracker:
    """Test cost tracking and budget enforcement."""

    def test_record_call(self):
        from core.cost_tracker import CostTracker
        with tempfile.TemporaryDirectory() as tmpdir:
            tracker = CostTracker(
                max_cost_per_run=1.0,
                cost_file=Path(tmpdir) / "cost.jsonl",
            )
            tracker.record_call(
                model="groq/llama-3.1",
                input_tokens=100,
                output_tokens=50,
                cost=0.001,
                task_type="classify",
                success=True,
                latency_ms=500,
            )
            assert tracker.run_cost == 0.001
            assert len(tracker.run_calls) == 1

    def test_budget_enforcement(self):
        from core.cost_tracker import CostTracker
        with tempfile.TemporaryDirectory() as tmpdir:
            tracker = CostTracker(
                max_cost_per_run=0.01,
                cost_file=Path(tmpdir) / "cost.jsonl",
            )
            tracker.record_call(
                model="test", input_tokens=0, output_tokens=0,
                cost=0.009, task_type="test", success=True, latency_ms=0,
            )
            assert tracker.can_afford(0.001)
            assert not tracker.can_afford(0.01)

    def test_run_summary(self):
        from core.cost_tracker import CostTracker
        with tempfile.TemporaryDirectory() as tmpdir:
            tracker = CostTracker(cost_file=Path(tmpdir) / "cost.jsonl")
            tracker.record_call(
                model="groq/llama", input_tokens=100, output_tokens=50,
                cost=0.001, task_type="classify", success=True, latency_ms=200,
            )
            tracker.record_call(
                model="groq/llama", input_tokens=100, output_tokens=50,
                cost=0.001, task_type="cvss", success=True, latency_ms=300,
            )
            summary = tracker.get_run_summary()
            assert summary["total_calls"] == 2
            assert summary["total_cost"] == 0.002


# ─── Test Agent Loader ───────────────────────────────────────────────

class TestAgentLoader:
    """Test agent definition loading."""

    def test_load_existing_agent(self):
        from agents.agent_loader import load_agent_def
        defn = load_agent_def("planner")
        assert defn.name in ("Planner", "planner")

    def test_load_missing_agent(self):
        from agents.agent_loader import load_agent_def
        defn = load_agent_def("nonexistent_agent_xyz")
        assert defn.name == "nonexistent_agent_xyz"

    def test_get_all_agents(self):
        from agents.agent_loader import get_all_agents
        agents = get_all_agents()
        assert isinstance(agents, dict)
        assert len(agents) >= 4  # planner, researcher, scanner, reporter


# ─── Test Strategic Compactor ────────────────────────────────────────

class TestStrategicCompactor:
    """Test prompt compression."""

    def test_no_compression_needed(self):
        from skills.strategic_compact.compactor import StrategicCompactor
        compactor = StrategicCompactor(max_tokens=1000)
        text = "Short text"
        assert compactor.compact(text) == text

    def test_compression_applied(self):
        from skills.strategic_compact.compactor import StrategicCompactor
        compactor = StrategicCompactor(max_tokens=100)
        long_text = "A" * 5000
        result = compactor.compact(long_text)
        assert len(result) < len(long_text)

    def test_compact_findings(self):
        from skills.strategic_compact.compactor import StrategicCompactor
        compactor = StrategicCompactor()
        findings = [
            {"vulnerability_type": "XSS", "severity": "high",
             "target": "example.com", "evidence": "x" * 500,
             "tool": "dalfox"},
            {"vulnerability_type": "SQLi", "severity": "critical",
             "target": "example.com", "evidence": "y" * 500,
             "tool": "nuclei"},
        ]
        compacted = compactor.compact_findings(findings, max_findings=5)
        assert len(compacted) == 2
        # Critical should come first
        assert compacted[0]["severity"] == "critical"


# ─── Test Continuous Learner ─────────────────────────────────────────

class TestContinuousLearner:
    """Test learning system."""

    def test_learn_from_finding(self):
        from skills.continuous_learning.learner import ContinuousLearner
        with tempfile.TemporaryDirectory() as tmpdir:
            learner = ContinuousLearner(
                store_path=Path(tmpdir) / "learn.jsonl"
            )
            learner.learn_from_finding({
                "tool": "nuclei",
                "vulnerability_type": "XSS",
                "severity": "high",
                "target": "example.com",
                "validated": True,
                "is_false_positive": False,
            })
            assert "nuclei:XSS" in learner._patterns

    def test_false_positive_learning(self):
        from skills.continuous_learning.learner import ContinuousLearner
        with tempfile.TemporaryDirectory() as tmpdir:
            learner = ContinuousLearner(
                store_path=Path(tmpdir) / "learn.jsonl"
            )
            learner.learn_from_finding({
                "tool": "nikto",
                "vulnerability_type": "Info Leak",
                "target": "test.example.com",
                "validated": False,
                "is_false_positive": True,
            })
            fp_prob = learner.is_likely_false_positive(
                "nikto", "Info Leak", "other.example.com"
            )
            assert fp_prob > 0


# ─── Test Knowledge Base ─────────────────────────────────────────────

class TestKnowledgeBase:
    """Test knowledge base storage."""

    def test_store_and_retrieve(self):
        from memory.knowledge_base import KnowledgeBase
        with tempfile.TemporaryDirectory() as tmpdir:
            kb = KnowledgeBase(db_path=Path(tmpdir) / "test.db")
            scan_id = kb.store_scan(
                target="example.com",
                mode="standard",
                duration=120.0,
                findings=[
                    {
                        "id": "test-1",
                        "tool": "nuclei",
                        "target": "example.com",
                        "vulnerability_type": "XSS",
                        "severity": "high",
                        "confidence": 0.8,
                        "cvss_score": 6.1,
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                        "evidence": "test evidence",
                        "validated": True,
                        "is_false_positive": False,
                        "metadata": {},
                    }
                ],
                metadata={"tools_used": ["nuclei"]},
            )
            assert scan_id > 0

            stats = kb.get_statistics()
            assert stats["total_scans"] == 1
            assert stats["total_findings"] == 1

    def test_target_history(self):
        from memory.knowledge_base import KnowledgeBase
        with tempfile.TemporaryDirectory() as tmpdir:
            kb = KnowledgeBase(db_path=Path(tmpdir) / "test.db")
            kb.store_scan("example.com", "standard", 60, [], {})
            kb.store_scan("example.com", "deep", 120, [], {})

            history = kb.get_target_history("example.com")
            assert history is not None
            assert history["scan_count"] == 2


# ─── Test Prompt Builders ────────────────────────────────────────────

class TestPromptBuilders:
    """Test AI prompt construction."""

    def test_classify_prompt(self):
        from agents.ai_engine import PromptBuilder
        prompt = PromptBuilder.classify_vulnerability({
            "tool": "nuclei",
            "type": "XSS",
            "target": "example.com",
            "evidence": "reflected parameter",
            "raw_output": "test output",
        })
        assert "vulnerability" in prompt.lower()
        assert "example.com" in prompt
        assert "JSON" in prompt

    def test_cvss_prompt(self):
        from agents.ai_engine import PromptBuilder
        prompt = PromptBuilder.score_cvss({
            "vulnerability_type": "SQL Injection",
            "target": "example.com",
            "evidence": "error-based",
        })
        assert "CVSS" in prompt
        assert "3.1" in prompt

    def test_chain_prompt(self):
        from agents.ai_engine import PromptBuilder
        prompt = PromptBuilder.analyze_chain([
            {"severity": "medium", "vulnerability_type": "XSS",
             "target": "example.com", "evidence": "reflected"},
            {"severity": "low", "vulnerability_type": "CSRF",
             "target": "example.com", "evidence": "no token"},
        ])
        assert "chain" in prompt.lower()

    def test_report_prompt(self):
        from agents.ai_engine import PromptBuilder
        prompt = PromptBuilder.generate_report(
            "example.com",
            [{"severity": "high", "vulnerability_type": "XSS",
              "target": "example.com"}],
            [{"name": "XSS chain", "combined_severity": "critical"}],
        )
        assert "report" in prompt.lower()
        assert "example.com" in prompt
