"""Regression checks for bounded native analysis and all four new MCP contracts."""

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastmcp import Client
from winarch_mcp.adapters.emulator import emulate_slice
from winarch_mcp.adapters.frida_bridge import frida_trace, make_script
from winarch_mcp.adapters.ghidra import _headless_export_c, _headless
from winarch_mcp.adapters.mem_dump import memory_dump, process_info, run_pe_sieve
from winarch_mcp.config import load_config
from winarch_mcp.server import create_server
from winarch_mcp.workspace import WorkspaceManager


def minimal_pe(path, code, x64=False):
    """A generated PE fixture, never loaded as native executable."""
    buf = bytearray(0x400)
    buf[:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    opt_size = 0xF0 if x64 else 0xE0
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664 if x64 else 0x14C, 1, 0, 0, 0,
                     opt_size, 0x2022 if x64 else 0x102)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x20B if x64 else 0x10B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)
    if x64:
        struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    else:
        struct.pack_into("<I", buf, opt + 28, 0x400000)
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", buf, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", buf, opt + 68, 3)
    section = opt + opt_size
    buf[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", buf, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, section + 36, 0x60000020)
    buf[0x200:0x200 + len(code)] = code
    path.write_bytes(buf)


class AdvancedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        config = self.root / "config.yaml"
        config.write_text("workspace_dir: workspace\n")
        self.config = load_config(config)
        self.workspace = WorkspaceManager(self.config)

    def test_unicorn_real_x86_x64_and_step_budget(self):
        for x64, code, reg in [(False, bytes.fromhex("b878563412"), "eax"),
                               (True, bytes.fromhex("48b87856341200000000"), "rax")]:
            target = self.root / f"fixture{x64}.exe"
            minimal_pe(target, code, x64)
            result = emulate_slice(str(target), "0x1000", hex(0x1000 + len(code)))
            self.assertTrue(result["ok"], result)
            self.assertTrue(result["completed"], result)
            self.assertEqual(result["registers"][reg], "0x12345678")
        target = self.root / "loop.exe"
        minimal_pe(target, bytes.fromhex("ebfe"))
        result = emulate_slice(str(target), "0x1000", "0x1002", max_steps=5)
        self.assertEqual(result["stop_reason"], "step_limit", result)
        self.assertFalse(result["completed"])

    def test_unicorn_buffer_readback_and_invalid_range(self):
        target = self.root / "buffer.exe"
        minimal_pe(target, bytes.fromhex("c6050000600041"))
        result = emulate_slice(str(target), "0x1000", "0x1007",
                               memory=[{"address": "0x600000", "size": 4096}],
                               read_back=[{"address": "0x600000", "size": 2}])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["read_back"][0]["hex"], "4100")
        self.assertFalse(emulate_slice(str(target), "0x1100", "0x3000")["ok"])
        self.assertFalse(emulate_slice(str(target), "0x1000", registers={"invalid": 1})["ok"])

    def test_frozen_emulator_uses_worker_and_survives_worker_failure(self):
        target = self.root / "fixture.exe"
        minimal_pe(target, b"\x90")
        worker = self.root / "winarch-emulator.exe"
        worker.write_bytes(b"fixture")
        self.config.tools["emulator_worker"] = worker
        with patch.object(sys, "frozen", True, create=True), patch(
                "winarch_mcp.adapters.emulator.run_command", return_value={
                    "ok": False, "returncode": 123, "error": {"code": "tool_failed"}}):
            result = emulate_slice(str(target), "0x1000", config=self.config)
        self.assertFalse(result["ok"])
        self.assertEqual(result["backend"], "isolated_unicorn_worker")

    def test_frida_generation_has_correct_arguments_and_unique_outputs(self):
        first = frida_trace(self.config, self.workspace, pid=1234)
        second = frida_trace(self.config, self.workspace, pid=1234)
        self.assertNotEqual(first["script"], second["script"])
        self.assertFalse(first["executed"])
        self.assertEqual(first["events"], 0)
        source = make_script("loader_trust")
        self.assertIn("module.findExportByName", source)
        self.assertIn("Process.attachModuleObserver", source)
        self.assertNotIn("retval.replace", source)
        self.assertNotIn("Module.findExportByName(", source)
        self.assertFalse(frida_trace(self.config, self.workspace, pid=1, process_name="x")["ok"])

    def test_pe_sieve_architecture_flags_fresh_output_and_failed_scan(self):
        tool = self.root / "pe-sieve32.exe"
        tool.write_bytes(b"fixture")
        self.config.tools["pe_sieve32"] = tool
        identity = {"pid": 123, "architecture": "x86", "created_at": 1}
        with patch("winarch_mcp.adapters.mem_dump.process_info", return_value=identity):
            first = memory_dump(self.config, self.workspace, pid=123, execute=False)
            second = memory_dump(self.config, self.workspace, pid=123, execute=False)
            self.assertNotEqual(first["output_dir"], second["output_dir"])
            self.assertEqual(first["command"][0], str(tool))
            self.assertIn("/imp", first["command"])
            self.assertFalse(memory_dump(self.config, self.workspace, pid=123, architecture="x64")["ok"])
        for code, good in [(0, False), (1, True), (2, True), (-1, False)]:
            with patch("winarch_mcp.adapters.mem_dump.run_command", return_value={
                    "ok": code == 0, "returncode": code, "timed_out": False}):
                self.assertEqual(run_pe_sieve(["fixture"], 1, self.root)["ok"], good)

    def test_export_preserves_input_and_scopes_output(self):
        target = self.root / "fixture.exe"
        minimal_pe(target, b"\x90")
        launcher = self.root / "analyzeHeadless.bat"
        launcher.write_text("fixture")
        self.config.tools["ghidra_headless"] = launcher
        before = target.read_bytes()

        def headless(command, **kwargs):
            report = Path(command[-3])
            report.write_text(json.dumps({"ok": True, "emitted": 1, "functions": []}))
            self.assertEqual(command[command.index("-import") + 1], str(target))
            self.assertIn("export_c", command)
            return {"ok": True}

        with patch("winarch_mcp.adapters.ghidra.run_command", side_effect=headless):
            result = _headless_export_c(str(target), self.config, 10, 2)
        self.assertTrue(result["ok"], result)
        self.assertEqual(target.read_bytes(), before)
        result = _headless_export_c(str(target), self.config, 10, 2, "../outside")
        self.assertFalse(result["ok"])

    def test_original_protected_core_is_excluded_before_headless_launch(self):
        core = Path(__file__).resolve().parents[1] / "targets/360Auto/360Auto.dll"
        if not core.is_file():
            self.skipTest("Protected reference artifact is not present.")
        with patch("winarch_mcp.adapters.ghidra.run_command") as launch:
            result = _headless_export_c(str(core), self.config, 10, 2)
            self.assertEqual(result["error"]["code"], "protected_target_excluded")
            result = _headless(str(core), self.config, "functions", "", 0, 10)
            self.assertEqual(result["error"]["code"], "protected_target_excluded")
            launch.assert_not_called()

    def test_explicit_analysis_budget_is_passed_and_reserves_export_time(self):
        target = self.root / "budget.exe"
        minimal_pe(target, b"\xc3")
        launcher = self.root / "analyzeHeadless.bat"
        launcher.write_text("fixture")
        self.config.tools["ghidra_headless"] = launcher
        self.config.headless_timeout = 300
        def headless(command, **kwargs):
            self.assertEqual(command[command.index("-analysisTimeoutPerFile")+1], "180")
            Path(command[-3]).write_text(json.dumps({"ok": True, "functions": []}))
            return {"ok": True}
        with patch("winarch_mcp.adapters.ghidra.run_command", side_effect=headless):
            result = _headless_export_c(str(target), self.config, 1, 1,
                                       analysis_timeout_seconds=180)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["auto_analysis_budget_seconds"], 180)
        self.config.headless_timeout = 200
        with patch("winarch_mcp.adapters.ghidra.run_command") as launch:
            result = _headless_export_c(str(target), self.config, 1, 1,
                                       analysis_timeout_seconds=180)
            self.assertFalse(result["ok"])
            launch.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Requires a Windows fixture process")
    def test_actual_frida_on_owned_fixture(self):
        process = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-c",
            "import ctypes,time\nfor _ in range(100):\n ctypes.WinDLL('version.dll'); time.sleep(.1)"])
        try:
            self.assertEqual(process_info(process.pid)["architecture"], "x64")
            result = frida_trace(self.config, self.workspace, pid=process.pid, duration=.8, execute=True)
            self.assertTrue(result["ok"], result)
            report = json.loads(Path(result["report"]).read_text(encoding="utf-8"))
            self.assertFalse(report["script_errors"])
            self.assertTrue(any(e["kind"] == "trace_ready" for e in report["events"]))
            self.assertTrue(any(e["kind"] == "api_enter" and "path" in e for e in report["events"]))
        finally:
            process.terminate()
            process.wait(10)

    @unittest.skipUnless(os.name == "nt", "Requires Windows pe-sieve")
    def test_actual_pe_sieve_on_owned_fixture(self):
        real = load_config().tool_path("pe_sieve64")
        if not real.is_file():
            self.skipTest("Optional pe-sieve is not installed.")
        self.config.tools["pe_sieve64"] = real
        process = subprocess.Popen([getattr(sys, "_base_executable", sys.executable),
                                    "-c", "import time; time.sleep(20)"])
        try:
            result = memory_dump(self.config, self.workspace, pid=process.pid)
            self.assertTrue(result["ok"], {k: v for k, v in result.items() if k != "scan"})
            self.assertTrue(Path(result["output_dir"], "result.json").is_file())
            self.assertEqual(result["process"]["architecture"], "x64")
        finally:
            process.terminate()
            process.wait(10)


class AdvancedProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_new_tools_return_structured_failures_and_generate_without_attach(self):
        async with Client(create_server()) as client:
            trace = (await client.call_tool("wa_frida_trace", {"pid": 12345})).data
            self.assertTrue(trace["ok"], trace)
            self.assertFalse(trace["executed"])
            result = (await client.call_tool("wa_emulate_slice", {
                "target": "nonexistent.exe", "start_rva": "0x1000"})).data
            self.assertFalse(result["ok"])
            result = (await client.call_tool("wa_memory_dump", {})).data
            self.assertFalse(result["ok"])
            result = (await client.call_tool("wa_ghidra_export_c", {"target": "missing.exe"})).data
            self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
