"""RC.02/RC.05/RC.06 regression unit tests for full inventory, PE64 class graph, and Capstone-vs-Rizin cross-validation."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from winarch_mcp.adapters.cpp_classes import analyze_cpp_classes
from winarch_mcp.config import load_config
from winarch_mcp.cross_validation.instructions import cross_validate_instructions
from winarch_mcp.workspace import WorkspaceManager

ROOT = Path(__file__).resolve().parents[1]
BENCH_BIN = ROOT / "benchmarks" / "bin"


class RCClosureRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg = load_config()
        self.cfg.workspace_dir = self.root / "ws"
        self.ws = WorkspaceManager(self.cfg)

    def test_instruction_cross_validation_distinguishes_representation_diff_and_confirmed_mismatch(self):
        phases = {
            "entry_disasm": {
                "ok": True,
                "instructions": [
                    {"address": "0x401000", "size": 2, "bytes": "7405", "mnemonic": "je", "op_str": "0x401007"},
                    {"address": "0x401002", "size": 1, "bytes": "c3", "mnemonic": "ret", "op_str": ""},
                ],
            },
            "rizin_entry_disasm": {
                "ok": True,
                "data": [
                    {"offset": 0x401000, "size": 2, "bytes": "7405", "disasm": "jz 0x401007", "jump": 0x401007},
                    {"offset": 0x401002, "size": 1, "bytes": "c3", "disasm": "retn"},
                ],
            },
        }
        cv = cross_validate_instructions(phases, None)
        self.assertEqual(cv["status"], "CROSS_VALIDATED")
        self.assertEqual(cv["boundary_matches"], 2)
        self.assertEqual(cv["mnemonic_normalized_matches"], 2)
        self.assertEqual(cv["branch_targets_matched"], 1)
        self.assertEqual(len(cv["representation_differences"]), 2)
        self.assertEqual(len(cv["disagreements"]), 0)

        # Now inject a genuine length/branch mismatch -> MUST report CONFIRMED_MISMATCH
        phases["rizin_entry_disasm"]["data"][0]["jump"] = 0x409999
        cv_bad = cross_validate_instructions(phases, None)
        self.assertEqual(cv_bad["status"], "CONFLICTING")
        self.assertEqual(cv_bad["disagreements"][0]["classification"], "CONFIRMED_MISMATCH")

    def test_pe64_class_graph_recovers_virtual_and_multiple_inheritance_when_fixture_built(self):
        rtti_on = BENCH_BIN / "pe64_class_hierarchy_rtti_on.exe"
        rtti_off = BENCH_BIN / "pe64_class_hierarchy_rtti_off.exe"
        if not rtti_on.is_file() or not rtti_off.is_file():
            self.skipTest("PE64 RTTI fixtures not compiled yet")
        res_on = analyze_cpp_classes(rtti_on, self.cfg, self.ws)
        self.assertTrue(res_on["ok"], res_on)
        names = {c["name"] for c in res_on["classes"]}
        for expected in ("ICoreNode", "ISerializable", "AbstractWorker", "NetworkWorker", "StorageWorker"):
            self.assertIn(expected, names)
        edges = {(e["derived"], e["base"], e["is_virtual_base"]) for e in res_on["class_graph"]["edges"]}
        self.assertIn(("NetworkWorker", "ICoreNode", True), edges)
        self.assertIn(("NetworkWorker", "ISerializable", False), edges)

        res_off = analyze_cpp_classes(rtti_off, self.cfg, self.ws)
        off_names = {c["name"] for c in res_off["classes"]}
        for user_cls in ("ICoreNode", "ISerializable", "AbstractWorker", "NetworkWorker", "StorageWorker"):
            self.assertNotIn(user_cls, off_names)

    def test_capa_unsupported_os_classifies_as_unsupported_not_failed(self):
        from winarch_mcp.pipeline_models import classify_engine_result, compute_pipeline_verdict, PhaseExecution

        res = {
            "ok": False,
            "available": True,
            "status": "UNSUPPORTED",
            "engine": "capa",
            "error": {"code": "unsupported_format", "message": "capa does not support this target format/OS (exit 18)."},
        }
        self.assertEqual(classify_engine_result(res), "UNSUPPORTED")
        verdict = compute_pipeline_verdict([
            PhaseExecution("lief", "lief", True, "t0", "t1", 0.01, "SUCCESS"),
            PhaseExecution("ghidra_decompile", "ghidra", True, "t0", "t1", 5.0, "SUCCESS"),
            PhaseExecution("capa", "capa", False, "t0", "t1", 1.0, "UNSUPPORTED"),
        ], cross_validation_completed=True)
        self.assertEqual(verdict["status"], "SUCCESS")
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["engines_succeeded"], 2)
        self.assertEqual(verdict["engines_failed"], 0)


if __name__ == "__main__":
    unittest.main()
