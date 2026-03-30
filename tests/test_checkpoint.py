"""Tests for core/checkpoint.py — Session checkpoint & resume."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.checkpoint import CheckpointManager, PHASE_ORDER


class TestCheckpointManager(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.cp = CheckpointManager(self.tmpdir, "nexus_test_123")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_save_creates_file(self):
        self.cp.save("phase_2_plan", {"plan": {"tasks": [1, 2, 3]}})
        self.assertTrue(self.cp.has_checkpoint())

    def test_load_restores_state(self):
        self.cp.save("phase_4_subs", {"subdomains": ["a.com", "b.com"]})
        cp2 = CheckpointManager(self.tmpdir, "nexus_test_123")
        state = cp2.load()
        self.assertEqual(state["last_phase"], "phase_4_subs")
        self.assertEqual(state["session_id"], "nexus_test_123")

    def test_get_phase_data(self):
        self.cp.save("phase_3_research", {"dns": "1.2.3.4", "tech": ["nginx"]})
        cp2 = CheckpointManager(self.tmpdir, "nexus_test_123")
        cp2.load()
        data = cp2.get_phase_data("phase_3_research")
        self.assertEqual(data["dns"], "1.2.3.4")

    def test_should_skip(self):
        self.cp.save("phase_4_subs", {"subs": []})
        cp2 = CheckpointManager(self.tmpdir, "nexus_test_123")
        cp2.load()
        self.assertTrue(cp2.should_skip("phase_4_subs"))
        self.assertFalse(cp2.should_skip("phase_5_probe"))

    def test_get_resume_phase(self):
        self.cp.save("phase_6_urls", {"urls": []})
        cp2 = CheckpointManager(self.tmpdir, "nexus_test_123")
        cp2.load()
        self.assertEqual(cp2.get_resume_phase(), "phase_7_nuclei")

    def test_clear(self):
        self.cp.save("phase_1_scope", {})
        self.assertTrue(self.cp.has_checkpoint())
        self.cp.clear()
        self.assertFalse(self.cp.has_checkpoint())

    def test_multiple_saves_accumulate(self):
        self.cp.save("phase_1_scope", {"scope": "ok"})
        self.cp.save("phase_2_plan", {"plan": "ok"})
        self.cp.save("phase_3_research", {"intel": "ok"})
        cp2 = CheckpointManager(self.tmpdir, "nexus_test_123")
        state = cp2.load()
        self.assertEqual(state["last_phase"], "phase_3_research")
        self.assertIn("phase_1_scope", state)
        self.assertIn("phase_2_plan", state)

    def test_summary(self):
        self.cp.save("phase_5_probe", {"hosts": []})
        s = self.cp.summary()
        self.assertEqual(s["session_id"], "nexus_test_123")
        self.assertTrue(s["has_checkpoint"])
        self.assertEqual(s["last_phase"], "phase_5_probe")

    def test_serialize_handles_sets(self):
        self.cp.save("test", {"items": {1, 2, 3}})
        cp2 = CheckpointManager(self.tmpdir, "nexus_test_123")
        state = cp2.load()
        data = cp2.get_phase_data("test")
        self.assertIsInstance(data["items"], list)
        self.assertEqual(sorted(data["items"]), [1, 2, 3])

    def test_no_checkpoint_returns_empty(self):
        cp = CheckpointManager(self.tmpdir, "nonexistent_session")
        state = cp.load()
        self.assertEqual(state, {})
        self.assertFalse(cp.has_checkpoint())

    def test_phase_order_consistency(self):
        self.assertGreater(len(PHASE_ORDER), 10)
        self.assertEqual(PHASE_ORDER[0], "phase_0_maestro")
        self.assertTrue(PHASE_ORDER[-1].startswith("phase_15"))


class TestFindLatest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_find_latest_empty(self):
        result = CheckpointManager.find_latest(self.tmpdir)
        self.assertIsNone(result)

    def test_find_latest_with_incomplete(self):
        cp = CheckpointManager(self.tmpdir, "nexus_12345")
        cp.save("phase_5_probe", {"hosts": []})
        result = CheckpointManager.find_latest(self.tmpdir)
        self.assertEqual(result, "nexus_12345")

    def test_find_latest_skips_completed(self):
        cp = CheckpointManager(self.tmpdir, "nexus_done")
        cp.save("phase_15_notify", {"complete": True})
        result = CheckpointManager.find_latest(self.tmpdir)
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
