"""Tests for v5.0 final fixes: observability, corpus, rate limiter, updater."""
import os,shutil,sys,tempfile,time,unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════ Observability ═══════════════════
from core.observability import MetricsCollector, JSONFormatter, setup_structured_logging
import logging

class TestMetrics(unittest.TestCase):
    def test_counter(self):
        m=MetricsCollector();m.inc("test_total");self.assertEqual(m._counters["test_total"],1)
    def test_gauge(self):
        m=MetricsCollector();m.set_gauge("active",5);self.assertEqual(m._gauges["active"],5)
    def test_histogram(self):
        m=MetricsCollector();m.observe("duration",1.5);m.observe("duration",2.5)
        self.assertEqual(len(m._histograms["duration"]),2)
    def test_scan_metrics(self):
        m=MetricsCollector();m.record_scan_start("t.com");m.record_scan_complete("t.com",60,10)
        self.assertEqual(m._gauges["nexus_scan_active"],0)
    def test_prometheus_format(self):
        m=MetricsCollector();m.inc("requests",5);m.observe("latency",0.5)
        out=m.to_prometheus()
        self.assertIn("requests",out);self.assertIn("latency",out)
    def test_to_dict(self):
        m=MetricsCollector();m.inc("x");d=m.to_dict()
        self.assertIn("uptime_sec",d);self.assertIn("counters",d)
    def test_labels(self):
        m=MetricsCollector();m.inc("req",labels={"method":"GET"})
        self.assertIn('method="GET"',list(m._counters.keys())[0])

class TestJSONFormatter(unittest.TestCase):
    def test_format(self):
        import json
        f=JSONFormatter();rec=logging.LogRecord("test","INFO","/","1","hello",(),None)
        out=f.format(rec);data=json.loads(out)
        self.assertEqual(data["message"],"hello");self.assertIn("timestamp",data)

# ═══════════════════ Knowledge Corpus ═══════════════════
from memory.knowledge_corpus import KnowledgeCorpus, BUILTIN_KNOWLEDGE

class TestBuiltinKnowledge(unittest.TestCase):
    def test_has_entries(self):
        self.assertGreater(len(BUILTIN_KNOWLEDGE),15)
    def test_entry_structure(self):
        for e in BUILTIN_KNOWLEDGE:
            self.assertIn("id",e);self.assertIn("type",e);self.assertIn("name",e)

class TestKnowledgeCorpus(unittest.TestCase):
    def setUp(self):
        self.tmpdir=Path(tempfile.mkdtemp())
        self.corpus=KnowledgeCorpus(self.tmpdir/"corpus.db")
    def tearDown(self):
        self.corpus.close();shutil.rmtree(self.tmpdir,True)
    def test_seeded(self):
        s=self.corpus.stats();self.assertGreater(s["builtin"],10)
    def test_search_type(self):
        r=self.corpus.search(vuln_type="sqli");self.assertGreater(len(r),0)
    def test_search_cwe(self):
        r=self.corpus.search(cwe="CWE-89");self.assertGreater(len(r),0)
    def test_search_tech(self):
        r=self.corpus.search(tech="php");self.assertGreater(len(r),0)
    def test_ai_context(self):
        ctx=self.corpus.get_ai_context("xss",["nodejs"])
        self.assertIn("XSS",ctx);self.assertIn("CWE",ctx)
    def test_learn_from_finding(self):
        self.corpus.learn_from_finding({"type":"new_vuln","url":"http://t.com","evidence":"A"*50,"tool":"manual"},
                                      accepted=True,bounty=100,confidence=0.8)
        s=self.corpus.stats();self.assertGreater(s["learned"],0)
    def test_learn_updates_existing(self):
        before=self.corpus.search(vuln_type="sqli")[0]["times_detected"]
        self.corpus.learn_from_finding({"type":"sqli","url":"http://t.com","evidence":"SQL error in query output"},
                                      accepted=True,confidence=0.8)
        after=self.corpus.search(vuln_type="sqli")[0]["times_detected"]
        self.assertEqual(after,before+1)
    def test_get_payloads(self):
        p=self.corpus.get_detection_payloads("sqli");self.assertGreater(len(p),0)
    def test_get_remediation(self):
        r=self.corpus.get_remediation("xss_reflected");self.assertIn("encod",r.lower())
    def test_stats(self):
        s=self.corpus.stats();self.assertIn("total",s);self.assertIn("by_category",s)

# ═══════════════════ API Rate Limiter ═══════════════════
from dashboard.api_rate_limit import DashboardRateLimiter

class TestDashboardRateLimiter(unittest.TestCase):
    def test_allow_normal(self):
        rl=DashboardRateLimiter();self.assertTrue(rl.allow(1,"1.1.1.1","/api/findings"))
    def test_block_excessive(self):
        rl=DashboardRateLimiter({"/api/test":(3,60)})
        for _ in range(3):rl.allow(1,"ip","/api/test")
        self.assertFalse(rl.allow(1,"ip","/api/test"))
    def test_login_limit(self):
        rl=DashboardRateLimiter()
        for _ in range(10):rl.allow(0,"ip","/auth/login")
        self.assertFalse(rl.allow(0,"ip","/auth/login"))
    def test_get_remaining(self):
        rl=DashboardRateLimiter();rl.allow(1,"ip","/api/scan/start")
        r=rl.get_remaining(1,"ip","/api/scan/start")
        self.assertIn("remaining",r);self.assertGreater(r["remaining"],0)
    def test_reset(self):
        rl=DashboardRateLimiter({"/api/x":(1,60)})
        rl.allow(1,"ip","/api/x");self.assertFalse(rl.allow(1,"ip","/api/x"))
        rl.reset(1,"ip");self.assertTrue(rl.allow(1,"ip","/api/x"))

# ═══════════════════ Auto-Updater ═══════════════════
from core.auto_updater import AutoUpdater, UPDATE_REGISTRY

class TestAutoUpdater(unittest.TestCase):
    def test_registry_has_tools(self):
        self.assertGreater(len(UPDATE_REGISTRY),8)
        self.assertIn("nuclei",UPDATE_REGISTRY)
    def test_get_status_empty(self):
        u=AutoUpdater();s=u.get_status()
        self.assertEqual(s["total"],0)

if __name__=="__main__":unittest.main()
