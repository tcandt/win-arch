"""Phase 06, 07, 08 tests: Cross-Validation Engine, SQLite Evidence DB, and PE64 RTTI handling."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

from winarch_mcp.adapters.cpp_classes import analyze_cpp_classes
from winarch_mcp.config import load_config
from winarch_mcp.cross_validation import run_cross_validation
from winarch_mcp.evidence_db import EvidenceDatabase
from winarch_mcp.orchestrator import auto_analyze
from winarch_mcp.workspace import WorkspaceManager


class CrossValidationAndEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg = load_config()
        self.cfg.workspace_dir = self.root / "ws"
        self.ws = WorkspaceManager(self.cfg)

    @unittest.skipUnless(os.name == "nt", "Windows PE integration test")
    def test_fast_pipeline_generates_cross_validation_and_evidence_db(self):
        res = auto_analyze(sys.executable, self.cfg, self.ws, depth="fast")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "SUCCESS")
        self.assertTrue(res["cross_validation_completed"])
        self.assertIsNotNone(res["evidence_db"])

        cv_dir = Path(res["run_dir"]) / "cross_validation"
        for fname in (
            "STRUCTURAL_CROSSCHECK.json",
            "ADDRESS_RECONCILIATION.json",
            "FUNCTION_MATCH_MATRIX.json",
            "INSTRUCTION_CROSSCHECK.json",
            "ENGINE_DISAGREEMENTS.json",
            "SEMANTIC_VALIDATION.json",
            "CROSS_VALIDATION_REPORT.md",
        ):
            self.assertTrue((cv_dir / fname).is_file(), f"Missing {fname}")

        db = EvidenceDatabase(res["evidence_db"])
        runs = db.query("runs", binary_sha256=res["sha256"])
        self.assertTrue(runs["ok"])
        self.assertEqual(runs["total"], 1)
        sections = db.query("sections", run_id=res["run_id"])
        self.assertGreater(sections["total"], 0)
        arts = db.query("artifacts", run_id=res["run_id"])
        self.assertGreater(arts["total"], 0)

        # Safe deletion
        self.assertTrue(db.delete_run(res["run_id"]))
        self.assertEqual(db.query("runs", run_id=res["run_id"])["total"], 0)

    def test_cross_validation_records_structural_disagreement_without_hiding_it(self):
        phases = {
            "pe_triage": {"ok": True, "pe": {"architecture": "x64", "bitness": 64, "image_base": "0x140000000", "entry_point_rva": "0x1000", "sections": [{}, {}], "import_dlls": ["KERNEL32.dll"], "imports": [], "export_count": 0}},
            "lief": {"ok": True, "binary": {"format": "PE", "machine": "AMD64", "bitness": 64, "image_base": "0x140000000", "entry_point": "0x140002000", "sections": [{}], "import_dlls": ["KERNEL32.dll"], "export_count": 0}},
        }
        cv = run_cross_validation(sys.executable, phases, self.root / "cv_conflict")
        self.assertEqual(cv["status"], "CONFLICTING")
        self.assertGreaterEqual(cv["disagreement_count"], 2)

    @unittest.skipUnless(os.name == "nt", "Windows PE64 RTTI non-C++ test")
    def test_pe64_binary_without_rtti_returns_not_applicable(self):
        res = analyze_cpp_classes(sys.executable, self.cfg, self.ws)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["bitness"], 64)
        self.assertIn(res["status"], {"NOT_APPLICABLE", "SUCCESS"})


if __name__ == "__main__":
    unittest.main()
