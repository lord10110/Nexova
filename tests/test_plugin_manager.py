"""Tests for core/plugin_manager.py — Plugin system."""
import asyncio
import shutil
import tempfile
import unittest
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.plugin_manager import PluginManager, PluginInfo


SAMPLE_SCANNER_PLUGIN = '''
PLUGIN_META = {
    "name": "Test Scanner",
    "type": "scanner",
    "version": "1.0",
    "author": "Test",
    "description": "A test scanner plugin",
}

class Plugin:
    async def run(self, target, endpoints, **kwargs):
        return {
            "critical": [],
            "high": [{"type": "test_vuln", "url": target, "severity": "high", "evidence": "test"}],
            "medium": [], "low": [], "info": [],
        }
'''

SAMPLE_PROCESSOR_PLUGIN = '''
PLUGIN_META = {
    "name": "Test Processor",
    "type": "processor",
    "version": "1.0",
}

class Plugin:
    async def process(self, findings, **kwargs):
        # Add a tag to all findings
        for sev, items in findings.items():
            for f in items:
                f["processed_by"] = "test_processor"
        return findings
'''

BAD_PLUGIN_NO_META = '''
class Plugin:
    async def run(self, target, endpoints, **kwargs):
        return {}
'''

BAD_PLUGIN_NO_CLASS = '''
PLUGIN_META = {"name": "No Class", "type": "scanner", "version": "1.0"}
# No Plugin class defined
'''


class TestPluginDiscovery(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.plugins_dir = self.tmpdir / "plugins"
        self.plugins_dir.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_discover_empty_dir(self):
        pm = PluginManager(self.plugins_dir)
        found = pm.discover()
        self.assertEqual(len(found), 0)

    def test_discover_valid_plugin(self):
        (self.plugins_dir / "scanner1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        found = pm.discover()
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].name, "Test Scanner")
        self.assertEqual(found[0].type, "scanner")

    def test_discover_multiple_types(self):
        (self.plugins_dir / "s1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        (self.plugins_dir / "p1.py").write_text(SAMPLE_PROCESSOR_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        found = pm.discover()
        self.assertEqual(len(found), 2)
        types = {f.type for f in found}
        self.assertIn("scanner", types)
        self.assertIn("processor", types)

    def test_skip_no_meta(self):
        (self.plugins_dir / "bad.py").write_text(BAD_PLUGIN_NO_META)
        pm = PluginManager(self.plugins_dir)
        found = pm.discover()
        self.assertEqual(len(found), 0)

    def test_skip_hidden_files(self):
        (self.plugins_dir / ".hidden.py").write_text(SAMPLE_SCANNER_PLUGIN)
        (self.plugins_dir / "__init__.py").write_text("")
        pm = PluginManager(self.plugins_dir)
        found = pm.discover()
        self.assertEqual(len(found), 0)


class TestPluginLoading(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.plugins_dir = self.tmpdir / "plugins"
        self.plugins_dir.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_load_valid_plugin(self):
        (self.plugins_dir / "s1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        loaded = pm.load_all()
        self.assertEqual(loaded, 1)
        scanners = pm.get_scanners()
        self.assertEqual(len(scanners), 1)
        self.assertIsNotNone(scanners[0].instance)

    def test_load_no_class_fails(self):
        (self.plugins_dir / "bad.py").write_text(BAD_PLUGIN_NO_CLASS)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        loaded = pm.load_all()
        self.assertEqual(loaded, 0)

    def test_disable_plugin(self):
        (self.plugins_dir / "s1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        pm.disable("Test Scanner")
        pm.load_all()
        self.assertEqual(len(pm.get_scanners()), 0)

    def test_enable_after_disable(self):
        (self.plugins_dir / "s1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        pm.disable("Test Scanner")
        pm.enable("Test Scanner")
        pm.load_all()
        self.assertEqual(len(pm.get_scanners()), 1)


class TestPluginExecution(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.plugins_dir = self.tmpdir / "plugins"
        self.plugins_dir.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_run_scanner_plugin(self):
        (self.plugins_dir / "s1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        pm.load_all()

        async def _test():
            results = await pm.run_scanner_plugins("https://test.com", [])
            self.assertEqual(len(results["high"]), 1)
            self.assertEqual(results["high"][0]["type"], "test_vuln")
            self.assertEqual(results["high"][0]["plugin"], "Test Scanner")

        asyncio.get_event_loop().run_until_complete(_test())

    def test_run_processor_plugin(self):
        (self.plugins_dir / "p1.py").write_text(SAMPLE_PROCESSOR_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        pm.load_all()

        async def _test():
            findings = {"critical": [], "high": [{"type": "xss", "url": "test"}],
                       "medium": [], "low": [], "info": []}
            result = await pm.run_processor_plugins(findings)
            self.assertEqual(result["high"][0]["processed_by"], "test_processor")

        asyncio.get_event_loop().run_until_complete(_test())

    def test_summary(self):
        (self.plugins_dir / "s1.py").write_text(SAMPLE_SCANNER_PLUGIN)
        pm = PluginManager(self.plugins_dir)
        pm.discover()
        pm.load_all()
        s = pm.summary()
        self.assertEqual(s["total"], 1)
        self.assertEqual(s["loaded"], 1)
        self.assertEqual(s["by_type"]["scanner"], 1)


if __name__ == "__main__":
    unittest.main()
