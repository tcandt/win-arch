"""FQ.01 Regression tests for canonical test log parsing, exit codes, unique tool matrix, and report consistency."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from winarch_mcp.reporting import (
    CanonicalQualityGateReport,
    audit_report_consistency,
    parse_unittest_execution,
    sha256_file,
    summarize_unique_tools,
    verify_sha256sums,
)


class ReportingIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_utf8_lf_pass_with_exit_code_zero(self) -> None:
        log = self.root / "utf8.log"
        log.write_bytes(b"test_a ... ok\ntest_b ... ok\n\n----------------------------------------------------------------------\nRan 2 tests in 0.123s\n\nOK\n")
        res = parse_unittest_execution(log, exit_code=0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["encoding"], "utf-8")
        self.assertEqual(res["newline_style"], "LF")
        self.assertEqual(res["ran"], 2)
        self.assertEqual(res["passed"], 2)

    def test_utf16_le_and_crlf_double_cr_do_not_mutate_file_or_fail_ok(self) -> None:
        log = self.root / "utf16.log"
        content = "test_a ... ok\r\r\nRan 1 test in 0.500s\r\r\n\r\r\nOK\r\r\n"
        raw = content.encode("utf-16")
        log.write_bytes(raw)
        res = parse_unittest_execution(log, exit_code=0)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["encoding"], "utf-16-le")
        self.assertEqual(res["newline_style"], "CRLF_DOUBLE")
        self.assertEqual(log.read_bytes(), raw)  # Must NEVER mutate log on disk

    def test_crlf_utf8_pass(self) -> None:
        log = self.root / "crlf.log"
        log.write_bytes(b"test_x ... ok\r\nRan 1 test in 0.010s\r\n\r\nOK\r\n")
        res = parse_unittest_execution(log, exit_code=0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["newline_style"], "CRLF")

    def test_powershell_stderr_wrapper_does_not_auto_pass_or_fail_and_flags_exit_1_contradiction(self) -> None:
        ps_log = self.root / "ps_wrapper.log"
        ps_log.write_text(
            ".\\.venv\\Scripts\\python.exe : test_a ... ok\r\r\n"
            "    + CategoryInfo : NotSpecified: (test_a ... ok:String) [], RemoteException\r\r\n"
            "    + FullyQualifiedErrorId : NativeCommandError\r\r\n"
            "Ran 96 tests in 44.335s\r\r\n\r\r\nOK\r\r\n",
            encoding="utf-8",
        )
        # Case A: Wrapper exited 1 while unittest printed OK -> must flag WRAPPER_EXIT_CONTRADICTION (not silent PASS or silent FAIL)
        res_wrap_1 = parse_unittest_execution(ps_log, exit_code=1, wrapper_exit_code=1)
        self.assertTrue(res_wrap_1["powershell_stderr_wrapper_detected"])
        self.assertFalse(res_wrap_1["ok"])
        self.assertEqual(res_wrap_1["verdict"], "WRAPPER_EXIT_CONTRADICTION")
        self.assertEqual(res_wrap_1["passed"], 96)

        # Case B: NativeCommandError string in log alongside FAILED test -> must be FAILED, not wrapper contradiction
        ps_fail = self.root / "ps_fail.log"
        ps_fail.write_text(
            "    + FullyQualifiedErrorId : NativeCommandError\n"
            "FAIL: test_x\n"
            "Ran 10 tests in 1.000s\n\nFAILED (failures=1)\n",
            encoding="utf-8",
        )
        res_fail = parse_unittest_execution(ps_fail, exit_code=1)
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["verdict"], "FAILED")
        self.assertEqual(res_fail["failures"], 1)

        # Case C: NativeCommandError string in log when direct python_exit_code=0 and wrapper_exit_code=0 -> PASS
        res_clean = parse_unittest_execution(ps_log, exit_code=0, wrapper_exit_code=0)
        self.assertTrue(res_clean["ok"])
        self.assertEqual(res_clean["verdict"], "PASS")

    def test_failed_and_skipped_logs(self) -> None:
        fail_log = self.root / "fail.log"
        fail_log.write_text("FAIL: test_bad\nRan 5 tests in 0.2s\n\nFAILED (failures=1, errors=1)\n", encoding="utf-8")
        r_fail = parse_unittest_execution(fail_log, exit_code=1)
        self.assertFalse(r_fail["ok"])
        self.assertEqual(r_fail["verdict"], "FAILED")
        self.assertEqual(r_fail["passed"], 3)

        skip_log = self.root / "skip.log"
        skip_log.write_text("test_s ... skipped 'reason'\nRan 5 tests in 0.2s\n\nOK (skipped=1)\n", encoding="utf-8")
        r_skip = parse_unittest_execution(skip_log, exit_code=0)
        self.assertFalse(r_skip["ok"])
        self.assertEqual(r_skip["verdict"], "SKIPPED")
        self.assertEqual(r_skip["skipped"], 1)
        self.assertEqual(r_skip["passed"], 4)

    def test_missing_exit_code_and_malformed_log(self) -> None:
        ok_log = self.root / "ok.log"
        ok_log.write_text("Ran 10 tests in 1.0s\n\nOK\n", encoding="utf-8")
        r_missing = parse_unittest_execution(ok_log, exit_code=None)
        self.assertFalse(r_missing["ok"])
        self.assertEqual(r_missing["verdict"], "MISSING_EXIT_CODE")

        bad_log = self.root / "bad.log"
        bad_log.write_text("truncated output without summary", encoding="utf-8")
        r_bad = parse_unittest_execution(bad_log, exit_code=0)
        self.assertFalse(r_bad["ok"])
        self.assertEqual(r_bad["verdict"], "MALFORMED_LOG")

        both_log = self.root / "both.log"
        both_log.write_text("Ran 5 tests in 0.2s\n\nFAILED (failures=1)\nOK\n", encoding="utf-8")
        r_both = parse_unittest_execution(both_log, exit_code=0)
        self.assertFalse(r_both["ok"])
        self.assertEqual(r_both["verdict"], "MALFORMED_LOG")
        self.assertTrue(r_both["contradictions"])

    def test_contradictory_report_duplicate_tools_stale_artifact_and_commit_mismatch(self) -> None:
        # Build contradictory JSON + MD + tool matrix + SHA256SUMS + provenance
        art_dir = self.root / "arts"
        art_dir.mkdir()
        f1 = art_dir / "REPORT.json"
        f1.write_text("{}", encoding="utf-8")
        old_ts = time.time() - 3600
        os.utime(f1, (old_ts, old_ts))
        sums = art_dir / "SHA256SUMS.txt"
        sums.write_text(f"{'0'*64}  REPORT.json\n", encoding="utf-8")

        tool_matrix = {
            "results": [
                {"tool": "wa_auto_analyze", "status": "VERIFIED_OPERATIONAL", "test_mode": "fast"},
                {"tool": "wa_auto_analyze", "status": "VERIFIED_OPERATIONAL", "test_mode": "standard"},
                {"tool": "wa_inspect_pe", "status": "VERIFIED_OPERATIONAL", "test_mode": "pe"},
                {"tool": "wa_frida_trace", "status": "CONTRACT_VERIFIED", "test_mode": "dry"},
            ]
        }
        tsum = summarize_unique_tools(tool_matrix["results"])
        self.assertEqual(tsum["total_calls"], 4)
        self.assertEqual(tsum["unique_tools_invoked"], 3)
        self.assertEqual(tsum["unique_tools_operational_verified"], 2)
        self.assertIn("wa_auto_analyze", tsum["duplicate_tool_calls"])

        bad_report = {
            "unit_tests": {"ran": 96, "passed": 96, "skipped": 0, "failures": 0, "errors": 0, "ok": False},
            "gates": {
                "Gate_B_PE64_Cpp_Class_Graph": {"summary": {"pe64_hierarchy_rtti_on": "5/5 (edges=6, vftables=8)"}},
                "Gate_D_Portable_30_Tool_Runtime": {"summary": {"verified_operational_calls": 3}},
            },
        }
        bad_md = "| Gate B | `pe64_class_hierarchy`: 5/5 (8 edges, 8 VTables) |"
        prov = {
            "head_commit": "aaaa1111",
            "reported_source_commit": "bbbb2222",
            "build_commit": "cccc3333",
            "source_build_commit_mismatch": True,
            "reported_commit_mismatch": True,
        }
        audit = audit_report_consistency(
            bad_report,
            bad_md,
            tool_matrix=tool_matrix,
            sha256sums_path=sums,
            provenance=prov,
            expected_artifact_names=["REPORT.json", "MISSING_FILE.json"],
            stale_after_commit_ts=time.time() - 60,
        )
        self.assertFalse(audit["consistent"])
        ids = {f["id"] for f in audit["findings"]}
        self.assertIn("UNIT_TEST_PASSED_OK_CONTRADICTION", ids)
        self.assertIn("MISSING_TEST_EXIT_CODE", ids)
        self.assertIn("JSON_VS_MD_INHERITANCE_EDGE_MISMATCH", ids)
        self.assertIn("DUPLICATE_TOOL_CALL_COUNT_INFLATION", ids)
        self.assertIn("SHA256SUMS_INTEGRITY_FAILURE", ids)
        self.assertIn("MISSING_EXPECTED_ARTIFACTS", ids)
        self.assertIn("STALE_ARTIFACTS_DETECTED", ids)
        self.assertIn("SOURCE_BUILD_COMMIT_MISMATCH", ids)

    def test_canonical_report_model_is_self_consistent(self) -> None:
        rep = CanonicalQualityGateReport(
            version="3.1.0",
            branch="feat/win-arch-3.1",
            source_commit="abc123",
            build_commit="abc123",
            generated_at="2026-12-02T00:00:00Z",
            release_decision="RELEASE_CANDIDATE",
            unit_tests={
                "ran": 100, "passed": 100, "skipped": 0, "failures": 0, "errors": 0,
                "exit_code": 0, "verdict": "PASS", "ok": True, "duration_seconds": 12.5,
            },
            binaries={"portable_mcp_exe": {"path": "dist-v3.1/winarch-mcp.exe", "size_bytes": 100, "sha256": "deadbeef"}},
            gates={"Gate_A": {"status": "VERIFIED", "summary": {"ok": True}}},
        )
        j = rep.to_json_dict()
        md = rep.render_markdown()
        self.assertIn("RELEASE_CANDIDATE", md)
        self.assertIn("100/100 PASS", md)
        audit = audit_report_consistency(j, md)
        self.assertTrue(audit["consistent"], audit)
        bad_fq_md = md.replace("RELEASE_CANDIDATE", "WINDOWS_CORE_RELEASE_READY").replace("100/100 PASS", "99/100 PASS")
        bad_audit = audit_report_consistency(j, bad_fq_md)
        self.assertFalse(bad_audit["consistent"])
        bad_ids = {f["id"] for f in bad_audit["findings"]}
        self.assertIn("JSON_VS_MD_RELEASE_DECISION_MISMATCH", bad_ids)
        self.assertIn("JSON_VS_MD_UNIT_TEST_MISMATCH", bad_ids)


if __name__ == "__main__":
    unittest.main()
