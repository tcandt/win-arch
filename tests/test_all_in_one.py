"""Semantic failure modes and external routing on generated PE fixtures."""
import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from winarch_mcp.adapters.pcode_z3 import simplify_pcode, pcode_z3_simplify
from winarch_mcp.adapters.vmp_unpack import vmp_unpack
from winarch_mcp.adapters.vmp_devirt import vmp_devirt, collect_outputs
from winarch_mcp.adapters.frida_bridge import make_script
from winarch_mcp.config import load_config
from winarch_mcp.workspace import WorkspaceManager
from test_advanced import minimal_pe


def ir(width=4, opcode="INT_XOR"):
    return {
        "nodes": [
            {"id": "x", "size": width, "space": "register", "offset": "0", "name": "x"},
            {"id": "y", "size": width, "space": "unique", "offset": "1"},
            {"id": "ret", "size": width, "space": "register", "offset": "8"}],
        "operations": [
            {"id": "op0", "block": 0, "address": "0x1000",
             "opcode": opcode, "output": "y", "inputs": ["x", "x"]},
            {"id": "op1", "block": 0, "address": "0x1001",
             "opcode": "RETURN", "output": None, "inputs": ["ret", "y"]}],
        "blocks": [{"id": 0, "incoming": [], "outgoing": []}], "entry_block": 0,
        "truncated": False,
    }


class AllInOneTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = self.root / "config.yaml"
        config.write_text("workspace_dir: workspace\n", encoding="utf8")
        self.cfg = load_config(config)
        self.ws = WorkspaceManager(self.cfg)

    def test_bitvector_claim_proof_and_counterexample_x86_x64(self):
        for width in [1, 4, 8]:
            data = ir(width)
            result = simplify_pcode(data, [
                {"node": "y", "expression": {"const": "0", "bits": width * 8}},
                {"node": "y", "expression": {"const": "1", "bits": width * 8}}])
            self.assertEqual(result["claims"][0]["verdict"], "PROVEN")
            self.assertEqual(result["claims"][1]["verdict"], "REFUTED")
            self.assertEqual(result["expressions"][0]["equivalence"]["solver"], "unsat")
            self.assertEqual(result["whole_function_equivalence"], "not_established")

    def test_memory_calls_cycles_truncation_never_proven(self):
        for opcode in ["LOAD", "CALL", "INDIRECT", "UNKNOWN"]:
            data = ir(opcode=opcode)
            result = simplify_pcode(data)
            self.assertEqual(result["expressions"][0]["equivalence"]["verdict"], "UNVERIFIED")
        data = ir()
        data["operations"][0]["inputs"] = ["y", "x"]
        self.assertEqual(simplify_pcode(data)["expressions"][0]["equivalence"]["verdict"], "UNVERIFIED")
        data = ir()
        data["truncated"] = True
        result = simplify_pcode(data, [{"node": "y", "expression": {"const": "0", "bits": 32}}])
        self.assertEqual(result["claims"][0]["verdict"], "UNVERIFIED")
        self.assertFalse(result["expressions"])

    def test_phi_uses_cfg_predecessor_guards(self):
        data = ir()
        data["nodes"] += [
            {"id": "zero", "size": 4, "space": "const", "offset": "0", "constant": True},
            {"id": "one", "size": 4, "space": "const", "offset": "1", "constant": True}]
        data["blocks"] = [
            {"id": 0, "incoming": [], "outgoing": [1, 2]},
            {"id": 1, "incoming": [0], "outgoing": [3]},
            {"id": 2, "incoming": [0], "outgoing": [3]},
            {"id": 3, "incoming": [1, 2], "outgoing": []}]
        data["operations"] = [
            {"id": "b", "block": 0, "address": "0x1000", "opcode": "CBRANCH",
             "output": None, "inputs": ["zero", "x"]},
            {"id": "p", "block": 3, "address": "0x1003", "opcode": "MULTIEQUAL",
             "output": "y", "inputs": ["zero", "one"]},
            {"id": "r", "block": 3, "address": "0x1004", "opcode": "RETURN",
             "output": None, "inputs": ["ret", "y"]}]
        claim = {"node": "y", "expression": {"op": "ne", "args": [{"var": "x"},
                   {"const": "0", "bits": 32}]}}
        self.assertEqual(simplify_pcode(data, [claim])["claims"][0]["verdict"], "PROVEN")
        data["blocks"][1]["incoming"].append(3)
        self.assertEqual(simplify_pcode(data, [claim])["claims"][0]["verdict"], "UNVERIFIED")

    def test_malformed_claim_is_data_and_invalid_target_is_structured(self):
        result = simplify_pcode(ir(), [{"node": "y", "expression": {"op": "__import__", "args": []}}])
        self.assertEqual(result["claims"][0]["verdict"], "UNVERIFIED")
        self.assertFalse(pcode_z3_simplify("missing.exe", "-1", self.cfg)["ok"])

    def test_unpack_and_devirt_architecture_gates_and_missing_builds(self):
        for x64 in [False, True]:
            path = self.root / f"test{x64}.exe"
            minimal_pe(path, b"\x90", x64)
            result = vmp_unpack(self.cfg, self.ws, target=str(path))
            self.assertEqual(result["error"]["code"], "prerequisites_missing" if x64
                             else "unsupported_static_target")
            result = vmp_devirt(str(path), self.cfg, self.ws)
            if x64:
                self.assertEqual(result["error"]["code"], "build_required")
            else:
                self.assertEqual(result["route"], "pcode_z3_frida_boundary")
            self.assertFalse(result["executed"])

    def test_verified_mergen_command_uses_preferred_va_and_fresh_copy(self):
        path = self.root / "fixture.exe"
        minimal_pe(path, b"\x90", True)
        tool = self.root / "lifter.exe"
        tool.write_bytes(b"fixture")
        self.cfg.tools["mergen_path"] = tool
        result = vmp_devirt(str(path), self.cfg, self.ws, "0x1000", execute=False)
        self.assertEqual(result["selected"], "mergen")
        self.assertEqual(result["command"][-1], "0x140001000")
        self.assertNotEqual(result["command"][1], str(path))
        self.assertEqual(path.read_bytes(), Path(result["command"][1]).read_bytes())
        self.assertFalse(vmp_devirt(str(path), self.cfg, self.ws, "0xdeadbeef")["ok"])

    def test_lossless_external_context_compression(self):
        content = ("define i64 @test() { ret i64 1 }\n" * 300).encode()
        (self.root / "output.ll").write_bytes(content)
        result = collect_outputs(self.root)[0]
        self.assertEqual(gzip.decompress(Path(result["gzip"]).read_bytes()), content)
        self.assertTrue(result["preview_truncated"])

    def test_new_frida_presets_cover_required_boundaries(self):
        source = make_script("api_boundary")
        for symbol in ["WinVerifyTrust", "LoadLibraryW", "ShellExecuteW", "CreateDXGIFactory1",
                       "BitBlt", "AccessibleObjectFromWindow", "WinHttpAddRequestHeaders"]:
            self.assertIn(symbol, source)
        self.assertIn("backtrace", make_script("dll_loader"))
        self.assertIn("WinHttpAddRequestHeaders", make_script("graphics_net"))


if __name__ == "__main__":
    unittest.main()
