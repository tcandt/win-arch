"""Integration tests for Win-Arch 3.0 multi-engine adapters and autonomous orchestrator."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from fastmcp import Client

from winarch_mcp.adapters.android import decompile_apk_jadx, unpack_apk_resources
from winarch_mcp.adapters.capa_analyzer import capa_analyze
from winarch_mcp.adapters.disasm import disassemble
from winarch_mcp.adapters.floss_strings import extract_strings
from winarch_mcp.adapters.lief_analyzer import inspect_binary_lief
from winarch_mcp.adapters.resources import extract_resources
from winarch_mcp.adapters.retdec import retdec_decompile
from winarch_mcp.adapters.rizin import rizin_analyze
from winarch_mcp.adapters.symbolic import symbolic_analyze
from winarch_mcp.adapters.triton_dba import triton_analyze
from winarch_mcp.adapters.yara_scanner import yara_scan
from winarch_mcp.config import load_config
from winarch_mcp.orchestrator import auto_analyze, detect_target_kind
from winarch_mcp.server import create_server
from winarch_mcp.workspace import WorkspaceManager


class MultiEngineAdapterTests(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg_isolated = load_config()
        self.cfg_isolated.workspace_dir = self.root / "ws"
        self.ws = WorkspaceManager(self.cfg_isolated)

    def test_lief_inspects_python_executable(self):
        res = inspect_binary_lief(sys.executable, max_imports=10, max_exports=10)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["engine"], "lief")
        self.assertIn(res["binary"]["format"], {"PE", "ELF", "Mach-O"})
        self.assertIn("sections", res["binary"])

    def test_capstone_disassembles_hex_and_pe(self):
        # x64: mov rax, rdi (48 89 f8); xor rax, 0x55 (48 83 f0 55); ret (c3)
        res = disassemble(hex_bytes="48 89 f8 48 83 f0 55 c3", arch="x64", base_address="0x401000")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["instruction_count"], 3)
        self.assertEqual([i["mnemonic"] for i in res["instructions"]], ["mov", "xor", "ret"])

        if os.name == "nt":
            pe_res = disassemble(target=sys.executable, size=32, max_instructions=5)
            self.assertTrue(pe_res["ok"], pe_res)
            self.assertGreater(pe_res["instruction_count"], 0)

    def test_yara_scans_inline_and_default_rules(self):
        sample = self.root / "sample.bin"
        sample.write_bytes(b"HEADER UPX0 UPX1 UPX! https://example.test/api")
        res = yara_scan(sample, self.cfg_isolated)
        self.assertTrue(res["ok"], res)
        self.assertGreaterEqual(res["rules_loaded"], 1)
        matched_names = {m["rule"] for m in res["matches"]}
        self.assertIn("Packer_UPX", matched_names)

        inline = yara_scan(sample, self.cfg_isolated, rule_text='rule CustomHit { strings: $a = "example.test" condition: $a }')
        self.assertTrue(inline["ok"], inline)
        self.assertIn("CustomHit", {m["rule"] for m in inline["matches"]})

    def test_strings_fast_mode_and_indicators(self):
        sample = self.root / "strings_sample.bin"
        sample.write_bytes(b"\x00\x00https://api.winarch.local/v1/check\x00HKLM\\Software\\WinArch\x00")
        res = extract_strings(sample, self.cfg_isolated, self.ws, mode="fast", min_length=4)
        self.assertTrue(res["ok"], res)
        self.assertIn("urls", res["indicators"])
        self.assertIn("registry", res["indicators"])

    @unittest.skipUnless(os.name == "nt", "PE resource test requires Windows executable")
    def test_pe_resources_extraction(self):
        res = extract_resources(sys.executable, self.cfg_isolated, self.ws, backend="pefile", dump_files=True)
        self.assertTrue(res["ok"], res)
        self.assertGreater(res["resource_count"], 0)
        self.assertTrue(Path(res["run_dir"]).is_dir())

    def test_angr_symbolic_info(self):
        res = symbolic_analyze(sys.executable, mode="info")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["engine"], "angr")
        self.assertIn("arch", res)

    def test_triton_symbolic_and_taint_propagation(self):
        # x64: mov rax, rdi; xor rax, 0x55; ret
        res = triton_analyze(
            hex_bytes="48 89 f8 48 83 f0 55 c3",
            arch="x64",
            concrete_registers={"rdi": 0x100},
            symbolize_registers=["rdi"],
            taint_registers=["rdi"],
            simplify_registers=["rax", "rdi"],
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["instructions_processed"], 3)
        self.assertTrue(res["registers"]["rax"]["tainted"])
        self.assertTrue(res["registers"]["rax"]["symbolized"])
        self.assertEqual(res["registers"]["rax"]["concrete"], hex(0x100 ^ 0x55))

    def test_rizin_info_if_installed(self):
        if not self.cfg.tool_path("rizin").is_file():
            self.skipTest("rizin not installed")
        res = rizin_analyze(sys.executable, self.cfg_isolated, self.ws, operation="info")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["engine"], "rizin")
        self.assertIsInstance(res["data"], dict)

    def test_missing_tools_return_structured_failures(self):
        fake_cfg = load_config()
        fake_cfg.tools["capa"] = self.root / "missing_capa.exe"
        fake_cfg.tools["retdec"] = self.root / "missing_retdec.exe"
        fake_cfg.tools["jadx"] = self.root / "missing_jadx.bat"
        fake_cfg.tools["apktool"] = self.root / "missing_apktool.jar"
        sample = self.root / "dummy.bin"
        sample.write_bytes(b"MZ" + b"\x00" * 64)

        self.assertEqual(capa_analyze(sample, fake_cfg, self.ws)["error"]["code"], "tool_missing")
        self.assertEqual(retdec_decompile(sample, fake_cfg, self.ws)["error"]["code"], "tool_missing")
        self.assertEqual(decompile_apk_jadx(sample, fake_cfg, self.ws)["error"]["code"], "tool_missing")
        self.assertEqual(unpack_apk_resources(sample, fake_cfg, self.ws)["error"]["code"], "tool_missing")

    def test_autonomous_orchestrator_fast_pipeline(self):
        self.assertEqual(detect_target_kind(Path(sys.executable)), "pe" if os.name == "nt" else "elf")
        res = auto_analyze(sys.executable, self.cfg_isolated, self.ws, depth="fast")
        self.assertTrue(res["ok"], res)
        self.assertTrue(Path(res["report_json"]).is_file())
        self.assertTrue(Path(res["report_markdown"]).is_file())
        payload = json.loads(Path(res["report_json"]).read_text(encoding="utf-8"))
        self.assertIn("lief", payload["phases"])
        self.assertIn("yara", payload["phases"])
        self.assertIn("strings", payload["phases"])
        self.assertIn("entry_disasm", payload["phases"])


class MultiEngineMCPProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_calls_for_new_engines(self):
        async with Client(create_server()) as client:
            dis = (await client.call_tool("wa_disassemble", {
                "hex_bytes": "90 c3", "arch": "x64",
            })).data
            self.assertTrue(dis["ok"])
            self.assertEqual([i["mnemonic"] for i in dis["instructions"]], ["nop", "ret"])

            tr = (await client.call_tool("wa_triton_analyze", {
                "hex_bytes": "48 89 f8 48 83 c0 01 c3",
                "arch": "x64",
                "concrete_registers": {"rdi": 41},
                "taint_registers": ["rdi"],
                "simplify_registers": ["rax"],
            })).data
            self.assertTrue(tr["ok"])
            self.assertEqual(tr["registers"]["rax"]["concrete"], hex(42))
            self.assertTrue(tr["registers"]["rax"]["tainted"])


if __name__ == "__main__":
    unittest.main()
