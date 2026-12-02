"""Phase 02 P0 regression tests: RetDec false success, orchestrator verdict, artifacts, Ghidra deep integration."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from winarch_mcp.adapters.retdec import retdec_decompile
from winarch_mcp.artifacts import validate_artifact, write_artifact_manifest
from winarch_mcp.config import load_config
from winarch_mcp.orchestrator import auto_analyze
from winarch_mcp.pipeline_models import PhaseExecution, compute_pipeline_verdict
from winarch_mcp.workspace import WorkspaceManager


class RetDecFalseSuccessRegressionTests(unittest.TestCase):
    """P0.03: All 7 RetDec regression cases."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg = load_config()
        self.cfg.workspace_dir = self.root / "ws"
        self.fake_retdec = self.root / "retdec-decompiler.exe"
        self.fake_retdec.write_bytes(b"fake")
        self.cfg.tools["retdec"] = self.fake_retdec
        self.ws = WorkspaceManager(self.cfg)
        self.sample = self.root / "sample.exe"
        self.sample.write_bytes(b"MZ" + b"\x00" * 128)

    def test_1_exit_0_valid_c_output(self):
        def _fake_run(cmd, **kwargs):
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("// Decompiled by RetDec\nint main(void) { return 0; }\n", encoding="utf-8")
            return {"ok": True, "available": True, "returncode": 0, "timed_out": False, "stdout": "", "stderr": ""}

        with patch("winarch_mcp.adapters.retdec.run_command", side_effect=_fake_run):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "SUCCESS")
        self.assertEqual(res["output_level"], "LEVEL_B_DECOMPILER_PSEUDOCODE")
        self.assertTrue(res["artifacts"][0]["valid"])

    def test_2_exit_0_missing_output_is_invalid_output(self):
        with patch("winarch_mcp.adapters.retdec.run_command", return_value={
            "ok": True, "available": True, "returncode": 0, "timed_out": False, "stdout": "", "stderr": "",
        }):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "INVALID_OUTPUT")
        self.assertEqual(res["error"]["code"], "output_missing")

    def test_3_exit_0_empty_output_is_invalid_output(self):
        def _fake_run(cmd, **kwargs):
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("   \n\t  ", encoding="utf-8")
            return {"ok": True, "available": True, "returncode": 0, "timed_out": False, "stdout": "", "stderr": ""}

        with patch("winarch_mcp.adapters.retdec.run_command", side_effect=_fake_run):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "INVALID_OUTPUT")
        self.assertEqual(res["error"]["code"], "empty_output")

    def test_4_nonzero_exit_code_is_failed(self):
        with patch("winarch_mcp.adapters.retdec.run_command", return_value={
            "ok": False, "available": True, "returncode": 1, "timed_out": False,
            "stdout": "", "stderr": "boom", "error": {"code": "tool_failed", "message": "exit 1"},
        }):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "FAILED")

    def test_4b_dll_not_found_exit_is_unavailable(self):
        with patch("winarch_mcp.adapters.retdec.run_command", return_value={
            "ok": False, "available": True, "returncode": -1073741515, "timed_out": False,
            "stdout": "", "stderr": "", "error": {"code": "tool_failed", "message": "dll missing"},
        }):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "UNAVAILABLE")
        self.assertEqual(res["error"]["code"], "missing_runtime_dll")

    def test_5_timeout_is_timeout(self):
        with patch("winarch_mcp.adapters.retdec.run_command", return_value={
            "ok": False, "available": True, "returncode": None, "timed_out": True,
            "stdout": "", "stderr": "", "error": {"code": "timeout", "message": "timed out"},
        }):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "TIMEOUT")

    def test_6_missing_executable_is_unavailable(self):
        self.cfg.tools["retdec"] = self.root / "does_not_exist.exe"
        res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "UNAVAILABLE")
        self.assertEqual(res["error"]["code"], "tool_missing")

    def test_7_malformed_non_c_output_is_invalid_output(self):
        def _fake_run(cmd, **kwargs):
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("NOT_C_GARBAGE_OUTPUT_WITHOUT_SYNTAX_12345", encoding="utf-8")
            return {"ok": True, "available": True, "returncode": 0, "timed_out": False, "stdout": "", "stderr": ""}

        with patch("winarch_mcp.adapters.retdec.run_command", side_effect=_fake_run):
            res = retdec_decompile(self.sample, self.cfg, self.ws)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "INVALID_OUTPUT")


class OrchestratorVerdictAndArtifactTests(unittest.TestCase):
    """P0.01, P0.02, P0.04 regressions."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg = load_config()
        self.cfg.workspace_dir = self.root / "ws"
        self.ws = WorkspaceManager(self.cfg)

    def test_skipped_never_counted_as_succeeded(self):
        execs = [
            PhaseExecution("p1", "e1", True, "t0", "t1", 0.1, "SUCCESS"),
            PhaseExecution("p2", "e2", False, "t0", "t1", 0.0, "SKIPPED"),
            PhaseExecution("p3", "e3", False, "t0", "t1", 0.0, "UNAVAILABLE"),
        ]
        v = compute_pipeline_verdict(execs)
        self.assertEqual(v["status"], "SUCCESS")
        self.assertEqual(v["engines_succeeded"], 1)
        self.assertEqual(v["engines_skipped"], 1)
        self.assertEqual(v["engines_unavailable"], 1)

    def test_required_engine_failure_cannot_return_ok_true(self):
        execs = [
            PhaseExecution("p1", "e1", True, "t0", "t1", 0.1, "SUCCESS"),
            PhaseExecution("ghidra_decompile", "ghidra", True, "t0", "t1", 0.0, "UNAVAILABLE"),
        ]
        v = compute_pipeline_verdict(execs)
        self.assertFalse(v["ok"])
        self.assertEqual(v["status"], "PARTIAL")
        self.assertFalse(v["analysis_completed"])
        self.assertEqual(len(v["errors"]), 1)

    def test_deep_pipeline_marks_partial_when_ghidra_missing(self):
        self.cfg.tools["ghidra_headless"] = self.root / "missing_ghidra.bat"
        self.cfg.tools["retdec"] = self.root / "missing_retdec.exe"
        self.cfg.tools["capa"] = self.root / "missing_capa.exe"
        self.cfg.tools["rizin"] = self.root / "missing_rizin.exe"
        self.cfg.tools["floss"] = self.root / "missing_floss.exe"
        res = auto_analyze(sys.executable, self.cfg, self.ws, depth="deep")
        self.assertTrue(res["report_generated"])
        self.assertFalse(res["ok"])
        self.assertFalse(res["analysis_completed"])
        self.assertEqual(res["status"], "PARTIAL")
        self.assertEqual(res["engine_status"]["ghidra_decompile"]["status"], "UNAVAILABLE")
        self.assertTrue(Path(res["artifact_manifest"]).is_file())

    def test_artifact_validation_and_manifest(self):
        good = self.root / "good.json"
        good.write_text('{"ok": true}', encoding="utf-8")
        bad = self.root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        a_good = validate_artifact(good, artifact_type="json", engine_producer="test", base_dir=self.root, require_json=True)
        a_bad = validate_artifact(bad, artifact_type="json", engine_producer="test", base_dir=self.root, require_json=True)
        a_missing = validate_artifact(self.root / "none.json", artifact_type="json", engine_producer="test", base_dir=self.root)
        self.assertTrue(a_good["valid"])
        self.assertEqual(a_bad["validation_status"], "MALFORMED")
        self.assertEqual(a_missing["validation_status"], "MISSING")
        manifest = write_artifact_manifest(self.root / "manifest.json", [a_good, a_bad, a_missing], run_id="r1", target_sha256="abc")
        parsed = json.loads(manifest.read_text(encoding="utf-8"))
        self.assertEqual(parsed["valid_artifacts"], 1)
        self.assertEqual(parsed["invalid_artifacts"], 2)


if __name__ == "__main__":
    unittest.main()
