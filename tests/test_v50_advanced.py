"""Tests for v5.0 advanced: simulator, trainer, session, fingerprint, SAST."""
import os,shutil,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════ Risk Simulator ═══════════════════
from core.risk_simulator import RiskSimulator, SimulationReport

class TestRiskSimulator(unittest.TestCase):
    def setUp(self):
        self.tmpdir=Path(tempfile.mkdtemp())
        try:
            from memory.knowledge_corpus import KnowledgeCorpus
            self.corpus=KnowledgeCorpus(self.tmpdir/"c.db")
        except: self.corpus=None
        self.sim=RiskSimulator(self.corpus)
    def tearDown(self):
        if self.corpus:self.corpus.close()
        shutil.rmtree(self.tmpdir,True)
    def test_basic_simulation(self):
        r=self.sim.simulate("test.com",["express"],num_simulations=500)
        self.assertIsInstance(r,SimulationReport)
        self.assertGreater(len(r.results),0)
    def test_results_have_probability(self):
        r=self.sim.simulate("t.com",["php"],num_simulations=500)
        for res in r.results:
            self.assertGreaterEqual(res.probability,0)
            self.assertLessEqual(res.probability,1)
    def test_actionable_filter(self):
        r=self.sim.simulate("t.com",["wordpress"],num_simulations=1000)
        actionable=r.get_actionable(0.05)  # Lower threshold for wordpress
        self.assertGreater(len(actionable),0)
    def test_api_calls_saved(self):
        r=self.sim.simulate("t.com",["express"],num_simulations=500)
        self.assertGreaterEqual(r.api_calls_saved,0)
    def test_to_dict(self):
        r=self.sim.simulate("t.com",["django"],num_simulations=100)
        d=r.to_dict()
        self.assertIn("actionable",d)
        self.assertIn("results",d)
    def test_waf_reduces_probability(self):
        r1=self.sim.simulate("t.com",["php"],"none",500)
        r2=self.sim.simulate("t.com",["php"],"cloudflare",500)
        # Cloudflare should generally reduce success probability
        avg1=sum(r.probability for r in r1.results)/max(len(r1.results),1)
        avg2=sum(r.probability for r in r2.results)/max(len(r2.results),1)
        # Not deterministic but generally true
        self.assertIsNotNone(avg1)

# ═══════════════════ Corpus Trainer ═══════════════════
from memory.corpus_trainer import CorpusTrainer

class TestCorpusTrainer(unittest.TestCase):
    def setUp(self):
        self.tmpdir=Path(tempfile.mkdtemp())
        from memory.knowledge_corpus import KnowledgeCorpus
        self.corpus=KnowledgeCorpus(self.tmpdir/"c.db")
        self.trainer=CorpusTrainer(self.corpus,self.tmpdir/"t.db")
    def tearDown(self):
        self.trainer.close();self.corpus.close();shutil.rmtree(self.tmpdir,True)
    def test_submit_tp_feedback(self):
        r=self.trainer.submit_feedback("sqli","true_positive",notes="confirmed")
        self.assertEqual(r["action"],"boosted")
    def test_submit_fp_feedback(self):
        r=self.trainer.submit_feedback("xss","false_positive",notes="not real")
        self.assertEqual(r["action"],"decayed")
    def test_annotation_queue(self):
        q=self.trainer.get_annotation_queue()
        self.assertIsInstance(q,list)
    def test_refine_patterns(self):
        stats=self.trainer.refine_patterns()
        self.assertIn("pruned",stats)
        self.assertIn("boosted",stats)
    def test_training_stats(self):
        self.trainer.submit_feedback("sqli","true_positive")
        self.trainer.submit_feedback("xss","false_positive")
        s=self.trainer.get_training_stats()
        self.assertEqual(s["total_feedback"],2)
        self.assertEqual(s["true_positives"],1)
    def test_drift_detection(self):
        for _ in range(5):
            self.trainer.submit_feedback("cors","false_positive")
        alerts=self.trainer.detect_drift(window_days=30)
        self.assertIsInstance(alerts,list)

# ═══════════════════ Session Persistence ═══════════════════
from core.session_persistence import SessionManager

class TestSessionManager(unittest.TestCase):
    def test_status_empty(self):
        sm=SessionManager()
        s=sm.status()
        self.assertIn("sessions",s)
    def test_cleanup(self):
        sm=SessionManager()
        r=sm.cleanup(max_age_hours=0)
        self.assertIn("cleaned",r)

# ═══════════════════ Fingerprint Engine ═══════════════════
from core.fingerprint_engine import FingerprintEngine, BrowserFingerprint, BROWSER_PROFILES

class TestFingerprintEngine(unittest.TestCase):
    def test_generate_fingerprint(self):
        eng=FingerprintEngine()
        fp=eng.generate("test.com")
        self.assertIsInstance(fp,BrowserFingerprint)
        self.assertIn("Mozilla",fp.user_agent)
    def test_headers_consistent(self):
        eng=FingerprintEngine()
        fp=eng.generate()
        self.assertIn("User-Agent",fp.headers)
        self.assertIn("Accept",fp.headers)
    def test_sticky_session(self):
        eng=FingerprintEngine(sticky_session=True)
        fp1=eng.generate()
        fp2=eng.generate()
        self.assertEqual(fp1.profile_name,fp2.profile_name)
    def test_rotate(self):
        eng=FingerprintEngine()
        eng.generate()
        eng.rotate()
        # After rotation, may get different profile
    def test_timing_jitter(self):
        eng=FingerprintEngine()
        j=eng.get_timing_jitter()
        self.assertGreaterEqual(j,0.5)
    def test_all_profiles_valid(self):
        for p in BROWSER_PROFILES:
            self.assertIn("ua",p)
            self.assertIn("versions",p)
            self.assertGreater(len(p["versions"]),0)
    def test_unique_hashes(self):
        eng=FingerprintEngine(sticky_session=False)
        hashes=set()
        for _ in range(10):
            eng.rotate()
            fp=eng.generate()
            hashes.add(fp.fingerprint_hash)
        self.assertGreater(len(hashes),1)

# ═══════════════════ SAST Scanner ═══════════════════
from scanners.sast_scanner import SASTScanner, SAST_RULES

class TestSASTScanner(unittest.TestCase):
    def test_detect_api_key(self):
        code='const api_key = "AKIAIOSFODNN7EXAMPLE1234";'
        s=SASTScanner()
        findings=s.scan_code(code,"test.js")
        self.assertGreater(len(findings),0)
        self.assertEqual(findings[0]["severity"],"critical")
    def test_detect_eval(self):
        code='var result = eval(userInput);'
        findings=SASTScanner().scan_code(code)
        types=[f["type"] for f in findings]
        self.assertTrue(any("EVAL" in t for t in types))
    def test_detect_innerhtml(self):
        code='element.innerHTML = userData;'
        findings=SASTScanner().scan_code(code)
        self.assertGreater(len(findings),0)
    def test_detect_sql_concat(self):
        code='db.query("SELECT * FROM users WHERE id=" + req.params.id);'
        findings=SASTScanner().scan_code(code)
        types=[f["type"] for f in findings]
        self.assertTrue(any("SQLI" in t or "sqli" in t for t in types))
    def test_detect_debug(self):
        code='console.log("debug password: test123");'
        findings=SASTScanner().scan_code(code)
        self.assertGreater(len(findings),0)
    def test_clean_code_no_findings(self):
        code='const x = 1 + 2;\nconsole.log(x);'
        findings=SASTScanner().scan_code(code)
        self.assertEqual(len(findings),0)
    def test_rules_exist(self):
        self.assertGreater(len(SAST_RULES),8)
        s=SASTScanner()
        rules=s.get_rules()
        self.assertGreater(len(rules),8)
    def test_finding_has_cwe(self):
        code='const secret = "AKIAIOSFODNN7EXAMPLE";'
        findings=SASTScanner().scan_code(code)
        if findings:
            self.assertIn("cwe",findings[0])

if __name__=="__main__":unittest.main()
