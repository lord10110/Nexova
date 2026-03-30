"""Tests for v5.0 commercial: report writer, wordlist, billing."""
import os,shutil,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ═══════════════════ Report Writer ═══════════════════
from agents.report_writer import ReportWriter

class TestReportWriter(unittest.TestCase):
    def test_generate_sqli_report(self):
        rw=ReportWriter()
        f={"type":"sqli","url":"http://t.com/login","severity":"high","evidence":"SQL syntax error","tool":"sqlmap","confidence":{"score":0.85,"tier":"HIGH","explanation":"strong evidence"}}
        r=rw.generate_report(f)
        self.assertIn("SQL",r);self.assertIn("Steps to Reproduce",r)
        self.assertIn("Impact",r);self.assertIn("Remediation",r);self.assertIn("curl",r)
    def test_generate_xss_report(self):
        rw=ReportWriter()
        f={"type":"xss_reflected","url":"http://t.com/search","severity":"medium","evidence":"<script>alert(1)</script>","tool":"dalfox"}
        r=rw.generate_report(f)
        self.assertIn("XSS",r.upper());self.assertIn("CVSS",r)
    def test_generate_cors_report(self):
        rw=ReportWriter()
        f={"type":"cors_misconfiguration","url":"http://t.com/api","severity":"medium","evidence":"ACAO reflects origin"}
        r=rw.generate_report(f)
        self.assertIn("Origin",r);self.assertIn("curl",r.lower())
    def test_generate_batch(self):
        rw=ReportWriter()
        findings={"high":[{"type":"sqli","url":"u","severity":"high","evidence":"err"}],"medium":[{"type":"xss_reflected","url":"u","severity":"medium","evidence":"xss"}],"low":[],"info":[],"critical":[]}
        reports=rw.generate_batch(findings)
        self.assertEqual(len(reports),2)
    def test_report_has_cvss(self):
        rw=ReportWriter()
        f={"type":"ssrf","url":"http://t.com","severity":"critical","evidence":"169.254.169.254"}
        r=rw.generate_report(f)
        self.assertIn("CVSS:3.1",r)
    def test_unknown_type(self):
        rw=ReportWriter()
        f={"type":"unknown_vuln","url":"http://t.com","severity":"low","evidence":"test"}
        r=rw.generate_report(f)
        self.assertIn("Steps to Reproduce",r)

# ═══════════════════ Smart Wordlist ═══════════════════
from core.smart_wordlist import SmartWordlistGenerator, TECH_PATHS, SENSITIVE_PATHS

class TestSmartWordlist(unittest.TestCase):
    def test_always_includes_sensitive(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate()
        self.assertIn("/.env",wl["paths"])
        self.assertIn("/.git/config",wl["paths"])
    def test_tech_specific(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate(tech_stack=["express"])
        self.assertIn("/graphql",wl["paths"])
        self.assertIn("/socket.io",wl["paths"])
    def test_django_paths(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate(tech_stack=["django"])
        self.assertIn("/admin",wl["paths"])
    def test_industry_fintech(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate(industry="fintech")
        self.assertIn("/api/payment",wl["paths"])
    def test_includes_params(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate(include_params=True)
        self.assertIn("id",wl["params"])
        self.assertIn("token",wl["params"])
    def test_subdomains_included(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate()
        self.assertIn("api",wl["subdomains"])
    def test_stats(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate(tech_stack=["laravel"])
        self.assertGreater(wl["stats"]["total_paths"],50)
    def test_save_to_file(self):
        gen=SmartWordlistGenerator()
        wl=gen.generate(tech_stack=["express"])
        tmpdir=tempfile.mkdtemp()
        try:
            files=gen.save_to_file(wl,tmpdir)
            self.assertIn("paths",files)
            self.assertTrue(Path(files["paths"]).exists())
        finally:
            shutil.rmtree(tmpdir,True)

# ═══════════════════ Billing ═══════════════════
from dashboard.billing import BillingManager

class TestBilling(unittest.TestCase):
    def setUp(self):
        self.tmpdir=Path(tempfile.mkdtemp())
        self.bm=BillingManager(self.tmpdir/"billing.db")
    def tearDown(self):
        self.bm.close();shutil.rmtree(self.tmpdir,True)
    def test_default_free(self):
        sub=self.bm.get_subscription(1)
        self.assertEqual(sub["tier"],"free")
    def test_upgrade(self):
        self.bm.get_subscription(1)  # Create subscription first
        self.bm.upgrade(1,"pro","sub_xxx")
        sub=self.bm.get_subscription(1)
        self.assertEqual(sub["tier"],"pro")
    def test_downgrade(self):
        self.bm.upgrade(1,"pro")
        self.bm.downgrade(1)
        sub=self.bm.get_subscription(1)
        self.assertEqual(sub["tier"],"free")
    def test_no_stripe_returns_none(self):
        url=self.bm.create_checkout_url(1,"pro")
        self.assertIsNone(url)  # No STRIPE_SECRET_KEY set

# ═══════════════════ Landing Page ═══════════════════
from dashboard.landing_page import LANDING_HTML

class TestLandingPage(unittest.TestCase):
    def test_has_content(self):
        self.assertIn("Nexus Hunter",LANDING_HTML)
        self.assertIn("$49",LANDING_HTML)
        self.assertIn("Start Free",LANDING_HTML)
    def test_has_comparison(self):
        self.assertIn("PentAGI",LANDING_HTML)
        self.assertIn("Nuclei",LANDING_HTML)
    def test_has_pricing(self):
        self.assertIn("Free",LANDING_HTML)
        self.assertIn("Pro",LANDING_HTML)
        self.assertIn("Enterprise",LANDING_HTML)

if __name__=="__main__":unittest.main()
