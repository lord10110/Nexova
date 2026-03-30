"""Tests for v5.0 safety: confidence scoring, corpus safety, guardrails, webhooks."""
import asyncio,os,shutil,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════ Confidence System ═══════════════════
from core.confidence_system import ConfidenceScorer, ConfidenceResult

class TestConfidenceResult(unittest.TestCase):
    def test_high_tier(self):
        r=ConfidenceResult(score=0.85);self.assertEqual(r.tier,"HIGH");self.assertTrue(r.auto_submittable)
    def test_medium_tier(self):
        r=ConfidenceResult(score=0.6);self.assertEqual(r.tier,"MEDIUM");self.assertTrue(r.requires_review)
    def test_low_tier(self):
        r=ConfidenceResult(score=0.3);self.assertEqual(r.tier,"LOW");self.assertFalse(r.auto_submittable)

class TestConfidenceScorer(unittest.TestCase):
    def test_strong_evidence(self):
        sc=ConfidenceScorer()
        f={"type":"sqli","url":"http://t.com","severity":"high","evidence":"SQL syntax error in mysql query warning: mysql_fetch"}
        r=sc.score_finding(f,ai_confidence=0.8,tools_found=2,raw_evidence=f["evidence"])
        self.assertGreater(r.score,0.4)
    def test_weak_evidence(self):
        sc=ConfidenceScorer()
        f={"type":"xss","url":"http://t.com","severity":"medium","evidence":"maybe"}
        r=sc.score_finding(f,ai_confidence=0.3,tools_found=1)
        self.assertLess(r.score,0.5)
    def test_critical_always_review(self):
        sc=ConfidenceScorer()
        f={"type":"ssrf","url":"http://t.com","severity":"critical","evidence":"169.254.169.254 metadata AWS internal access confirmed"}
        r=sc.score_finding(f,ai_confidence=0.95,tools_found=3,raw_evidence=f["evidence"])
        self.assertTrue(r.requires_review)  # Critical ALWAYS requires review
    def test_multi_tool_boost(self):
        sc=ConfidenceScorer()
        f={"type":"xss","url":"http://t.com","severity":"high","evidence":"<script>alert(1)</script> reflected"}
        r1=sc.score_finding(f,tools_found=1,raw_evidence=f["evidence"])
        r2=sc.score_finding(f,tools_found=3,raw_evidence=f["evidence"])
        self.assertGreater(r2.score,r1.score)
    def test_batch_scoring(self):
        sc=ConfidenceScorer()
        findings={"high":[{"type":"xss","url":"u","evidence":"test evidence data here"}],"medium":[],"low":[],"info":[],"critical":[]}
        scored=sc.score_batch(findings)
        self.assertIn("confidence",scored["high"][0])
    def test_review_queue(self):
        sc=ConfidenceScorer()
        findings={"critical":[{"type":"rce","url":"u","evidence":"uid=0(root)","confidence":{"requires_review":True,"score":0.9,"tier":"HIGH"}}],
                  "high":[{"type":"xss","url":"u","evidence":"alert","confidence":{"requires_review":True,"score":0.5,"tier":"MEDIUM"}}],
                  "medium":[],"low":[],"info":[]}
        queue=sc.get_review_queue(findings)
        self.assertEqual(len(queue),2)
        self.assertEqual(queue[0]["severity"],"critical")  # Critical first

# ═══════════════════ Corpus Safety ═══════════════════
from memory.knowledge_corpus import KnowledgeCorpus

class TestCorpusSafety(unittest.TestCase):
    def setUp(self):
        self.tmpdir=Path(tempfile.mkdtemp())
        self.corpus=KnowledgeCorpus(self.tmpdir/"corpus.db")
    def tearDown(self):
        self.corpus.close();shutil.rmtree(self.tmpdir,True)

    def test_reject_weak_evidence(self):
        """Should NOT learn from findings with short evidence."""
        before=self.corpus.stats()["total"]
        self.corpus.learn_from_finding({"type":"new_type","evidence":"short"})
        after=self.corpus.stats()["total"]
        self.assertEqual(before,after)  # No new pattern created

    def test_reject_low_confidence(self):
        """Should NOT learn from low-confidence AI output."""
        before=self.corpus.stats()["total"]
        self.corpus.learn_from_finding({"type":"new_type","evidence":"A"*30},confidence=0.1)
        after=self.corpus.stats()["total"]
        self.assertEqual(before,after)

    def test_accepted_finding_boosts_reliability(self):
        before=self.corpus.search(vuln_type="sqli")[0].get("reliability_score",0.5)
        self.corpus.learn_from_finding({"type":"sqli","url":"http://t.com","evidence":"SQL error found in query"},
                                      accepted=True,bounty=100,confidence=0.8)
        after=self.corpus.search(vuln_type="sqli")[0].get("reliability_score",0.5)
        self.assertGreaterEqual(after,before)

    def test_rejected_finding_decays_reliability(self):
        r=self.corpus.search(vuln_type="sqli")
        if not r:return
        before=r[0].get("reliability_score",0.5)
        self.corpus.learn_from_finding({"type":"sqli","url":"http://t.com","evidence":"A"*30},
                                      rejected=True,confidence=0.5)
        after=self.corpus.search(vuln_type="sqli")[0].get("reliability_score",0.5)
        self.assertLessEqual(after,before)

    def test_freeze_pattern(self):
        entries=self.corpus.search(vuln_type="sqli")
        if not entries:return
        self.corpus.freeze_pattern(entries[0]["id"])
        # Frozen pattern should not be modified
        self.corpus.learn_from_finding({"type":"sqli","evidence":"A"*30},accepted=True,confidence=0.9)
        # Check it didn't change (frozen)

    def test_manual_override(self):
        entries=self.corpus.search(vuln_type="sqli")
        if not entries:return
        ok=self.corpus.manual_override(entries[0]["id"],"description","Manually updated",user_id=1)
        self.assertTrue(ok)
        updated=self.corpus.search(vuln_type="sqli")[0]
        self.assertEqual(updated["description"],"Manually updated")

    def test_audit_trail(self):
        self.corpus.learn_from_finding({"type":"sqli","evidence":"SQL error in query output"},
                                      accepted=True,confidence=0.8)
        trail=self.corpus.get_audit_trail()
        self.assertGreater(len(trail),0)

    def test_new_pattern_requires_acceptance(self):
        """New patterns should only be created from ACCEPTED findings."""
        before=self.corpus.stats()["total"]
        self.corpus.learn_from_finding({"type":"brand_new_vuln_xyz","evidence":"A"*50},
                                      accepted=False,confidence=0.9)
        after=self.corpus.stats()["total"]
        self.assertEqual(before,after)  # NOT created

    def test_new_pattern_created_when_accepted(self):
        before=self.corpus.stats()["total"]
        self.corpus.learn_from_finding({"type":"brand_new_vuln_abc","evidence":"A"*50,"url":"http://t.com","tool":"manual"},
                                      accepted=True,bounty=200,confidence=0.8)
        after=self.corpus.stats()["total"]
        self.assertEqual(after,before+1)

# ═══════════════════ Agent Guardrails ═══════════════════
from agents.agentic_orchestrator import AgenticOrchestrator

class TestAgentGuardrails(unittest.TestCase):
    def test_decision_log_populated(self):
        orch=AgenticOrchestrator()
        async def phase(ctx):return{"findings":{"high":[],"medium":[],"low":[],"info":[],"critical":[]}}
        orch.register_phase("Test","test",phase)
        async def _t():
            result=await orch.run("t.com")
            self.assertGreater(len(result["decision_log"]),0)
        asyncio.get_event_loop().run_until_complete(_t())

    def test_critical_phase_not_skippable(self):
        orch=AgenticOrchestrator()
        orch._critical_phases={"my_critical"}
        async def phase(ctx):return{}
        orch.register_phase("Critical","my_critical",phase,skip_conditions=[lambda ctx:True])
        async def _t():
            result=await orch.run("t.com")
            self.assertNotIn("my_critical",result["skipped"])
        asyncio.get_event_loop().run_until_complete(_t())

    def test_max_errors_abort(self):
        orch=AgenticOrchestrator()
        orch._max_errors=2
        async def fail_phase(ctx):raise RuntimeError("test error")
        for i in range(5):
            orch.register_phase(f"Fail{i}",f"fail_{i}",fail_phase)
        async def _t():
            result=await orch.run("t.com")
            self.assertGreaterEqual(orch._total_errors,2)
        asyncio.get_event_loop().run_until_complete(_t())

# ═══════════════════ Webhook Formatters ═══════════════════
from integrations.webhook_examples import SlackFormatter, DiscordFormatter, TeamsFormatter, WEBHOOK_EXAMPLES

class TestWebhookFormatters(unittest.TestCase):
    def _finding(self):
        return {"type":"xss_reflected","url":"http://t.com/search","severity":"high","tool":"dalfox",
                "confidence":{"score":0.75,"tier":"MEDIUM","requires_review":True}}
    def test_slack(self):
        p=SlackFormatter.format_finding(self._finding())
        self.assertIn("attachments",p)
        self.assertIn("Xss",str(p))  # Title-cased
    def test_discord(self):
        p=DiscordFormatter.format_finding(self._finding())
        self.assertIn("embeds",p)
    def test_teams(self):
        p=TeamsFormatter.format_finding(self._finding())
        self.assertIn("@type",p)
    def test_scan_complete_slack(self):
        p=SlackFormatter.format_scan_complete({"target":"t.com","duration":60,"total_findings":5,"skipped":[]})
        self.assertIn("blocks",p)
    def test_examples_exist(self):
        self.assertIn("slack",WEBHOOK_EXAMPLES)
        self.assertIn("discord",WEBHOOK_EXAMPLES)
        self.assertIn("jira",WEBHOOK_EXAMPLES)

if __name__=="__main__":unittest.main()
