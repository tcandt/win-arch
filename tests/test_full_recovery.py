"""Windows segment setup, evidence-preserving fallback and capture trigger semantics."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from winarch_mcp.adapters.emulator import emulate_slice
from winarch_mcp.adapters.pcode_z3 import simplify_raw_pcode, lift_executed_blocks
from winarch_mcp.capture_tree import CapturePolicy, capture
from winarch_mcp.config import load_config
from test_advanced import minimal_pe


class FullRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = self.root / "config.yaml"
        config.write_text("workspace_dir: workspace\n", encoding="utf8")
        self.cfg = load_config(config)

    def test_x86_fs_self_peb_and_seh_read_write(self):
        for code, value in [
            ("64a118000000", 0x7FFDE000),
            ("64a130000000", 0x7FFDF000),
            ("64a100000000", 0xFFFFFFFF),
            ("64c705000000007856341264a100000000", 0x12345678),
        ]:
            path = self.root / "fs.exe"
            raw = bytes.fromhex(code)
            minimal_pe(path, raw)
            result = emulate_slice(str(path), "0x1000", hex(0x1000 + len(raw)), config=self.cfg)
            self.assertTrue(result["completed"], result)
            self.assertEqual(int(result["registers"]["eax"], 16), value)
        without = emulate_slice(str(path), "0x1000", windows_environment=False, config=self.cfg)
        self.assertFalse(without["ok"])

    def test_x64_gs_self_and_peb(self):
        for code, expected in [("65488b042530000000", 0x7FFDE000),
                               ("65488b042560000000", 0x7FFDF000)]:
            path = self.root / "gs.exe"
            raw = bytes.fromhex(code)
            minimal_pe(path, raw, True)
            result = emulate_slice(str(path), "0x1000", hex(0x1000 + len(raw)), config=self.cfg)
            self.assertTrue(result["completed"], result)
            self.assertEqual(int(result["registers"]["rax"], 16), expected)

    def test_trace_persists_actual_bytes_deltas_and_stops_on_unknown(self):
        path = self.root / "trace.exe"
        minimal_pe(path, bytes.fromhex("b80100000083c002ebfe"))
        result = emulate_slice(str(path), "0x1000", "0x100a", max_steps=20, trace=True, config=self.cfg)
        self.assertEqual(result["stop_reason"], "step_limit")
        full = json.loads(Path(result["trace_report"]).read_text(encoding="utf8"))
        self.assertTrue(full["executed_blocks"])
        self.assertEqual(full["execution_trace"][0]["hex"], "b801000000")
        self.assertTrue(full["last_register_changes"])
        self.assertEqual(int(result["registers"]["eax"], 16), 3)
        self.assertFalse(emulate_slice(str(path), "0x1000", trace=True, max_steps=50001)["ok"])

    def test_unpack_readiness_never_becomes_completion_proof(self):
        policy = CapturePolicy(loaded_at=10)
        self.assertIsNone(policy.reason({}, 10.1, 10000))
        self.assertIsNone(policy.reason({"iat_calls": 3, "last_iat_ms": 9999,
                                        "protection_candidates": 1}, 11, 10000))
        ready = policy.reason({"iat_calls": 3, "last_iat_ms": 8000,
                               "protection_candidates": 1}, 12, 10000)
        self.assertIn("heuristic", ready)
        self.assertIn("unknown", ready)
        self.assertIn("deadline", policy.reason({}, 18, 20000))

    def test_raw_instruction_slice_is_not_claimed_as_function_recovery(self):
        register = {"space": "register", "offset": "0", "size": 4, "constant": False}
        out = {"space": "unique", "offset": "100", "size": 4, "constant": False}
        result = simplify_raw_pcode({"instructions": [{"address": "00401000", "assembly": "XOR EAX,EAX",
            "pcode": [{"opcode": "INT_XOR", "output": out, "inputs": [register, register]}]}]})
        self.assertEqual(result["whole_function_equivalence"], "not_established")
        self.assertEqual(result["slices"][0]["expressions"][0]["equivalence"]["verdict"], "PROVEN")

    def test_guest_guard_precedes_any_target_execution(self):
        with self.assertRaises(ValueError):
            capture(self.root / "missing.exe", self.root / "out", self.root / "scanner.exe", 8, 45)

    def test_raw_lift_requires_a_successful_nonempty_report(self):
        trace = {"executed_blocks": [{"address": "0x401000", "rva": "0x1000", "hex": "90",
                                      "block_bytes_truncated": False}]}
        for report in [None, {"ok": False, "instruction_count": 0},
                       {"ok": True, "instruction_count": 0}]:
            root = self.root / f"lift-{report is None}-{bool(report and report.get('ok'))}"
            root.mkdir()

            def run(command, **kwargs):
                self.assertEqual(command[command.index("WinArchRawPcode.java") + 1], "va:0x401000")
                if report is not None:
                    Path(command[-2]).write_text(json.dumps(report), encoding="utf8")
                return {"ok": True}

            with patch("winarch_mcp.adapters.pcode_z3.run_command", side_effect=run):
                result = lift_executed_blocks(trace, self.cfg, root)
            self.assertEqual(result["blocks_lifted"], 0)
            self.assertFalse(result["blocks"][0]["ok"])
            self.assertEqual(result["blocks"][0]["status"], "lift_unavailable")


if __name__ == "__main__":
    unittest.main()
