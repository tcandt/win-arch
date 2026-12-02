"""Regression tests for FQ.02–FQ.06: canonical class graph, resource parsers, callback seeds, CFG, and full CV."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from winarch_mcp.adapters.callbacks import discover_validated_function_seeds
from winarch_mcp.adapters.cpp_classes import analyze_cpp_classes
from winarch_mcp.adapters.resources import extract_resources
from winarch_mcp.address_space import BinaryAddressSpace
from winarch_mcp.config import load_config
from winarch_mcp.cross_validation.cfg import extract_capstone_cfg_edges
from winarch_mcp.cross_validation.instructions import full_cross_validate_instructions
from winarch_mcp.workspace import WorkspaceManager

ROOT = Path(__file__).resolve().parents[1]
BENCH_BIN = ROOT / "benchmarks" / "bin"


class FQQualityGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg = load_config()
        self.cfg.workspace_dir = self.root / "ws"
        self.ws = WorkspaceManager(self.cfg)

    def test_canonical_class_graph_pe32_and_pe64_parity_and_direct_vs_transitive(self) -> None:
        x86 = BENCH_BIN / "native_core_msvc_x86_release.exe"
        x64 = BENCH_BIN / "native_core_msvc_x64_release.exe"
        if not x86.is_file() or not x64.is_file():
            self.skipTest("Benchmark binaries not compiled")
        r32 = analyze_cpp_classes(x86, self.cfg, self.ws)
        r64 = analyze_cpp_classes(x64, self.cfg, self.ws)
        self.assertTrue(r32["ok"] and r64["ok"])
        self.assertEqual(r32["schema_version"], "2.0")
        self.assertEqual(r64["schema_version"], "2.0")
        self.assertEqual(r32["direct_edge_count"], r64["direct_edge_count"])
        self.assertEqual(r32["transitive_edge_count"], r64["transitive_edge_count"])
        edges64 = {(e["derived"], e["base"], e["edge_kind"]) for e in r64["class_graph"]["edges"]}
        self.assertIn(("BaseEngine", "IProcessor", "DIRECT"), edges64)
        self.assertIn(("CryptoEngine", "BaseEngine", "DIRECT"), edges64)
        self.assertIn(("CryptoEngine", "IAuditable", "DIRECT"), edges64)
        self.assertIn(("CryptoEngine", "IProcessor", "TRANSITIVE"), edges64)

    def test_structured_gui_resource_decoding_dialog_menu_string(self) -> None:
        gui = BENCH_BIN / "gui_arch_msvc_x64_release.exe"
        if not gui.is_file():
            self.skipTest("gui_arch_msvc_x64_release.exe not built")
        res = extract_resources(gui, self.cfg, self.ws, dump_files=False)
        self.assertTrue(res["ok"])
        self.assertTrue(any(s["string_id"] == 201 for s in res["parsed_strings"]))
        self.assertGreaterEqual(len(res["parsed_dialogs"]), 1)
        self.assertGreaterEqual(len(res["parsed_menus"]), 1)
        menu_ids = {item["id"] for m in res["parsed_menus"] for item in m["items"] if item["id"] is not None}
        self.assertTrue({40001, 40002, 40003}.issubset(menu_ids))

    def test_validated_callback_and_crt_initializer_discovery_on_gui_fixture(self) -> None:
        gui = BENCH_BIN / "gui_dialog_msvc_x86_release.exe"
        if not gui.is_file():
            self.skipTest("gui_dialog_msvc_x86_release.exe not built")
        res = discover_validated_function_seeds(gui)
        self.assertTrue(res["ok"])
        cb_rvas = {c["rva"] for c in res["callbacks"]}
        init_rvas = {i["rva"] for i in res["initializers"]}
        self.assertIn("0x1030", cb_rvas)   # WinArchDialogProc
        self.assertIn("0x1000", init_rvas) # ??__Eg_controller@@YAXXZ
        self.assertIn("0xe210", init_rvas) # ??__Fg_controller@@YAXXZ

        gui_arch_x64 = BENCH_BIN / "gui_arch_msvc_x64_release.exe"
        if gui_arch_x64.is_file():
            res64 = discover_validated_function_seeds(gui_arch_x64)
            self.assertTrue(res64["ok"])
            roles64 = {c["callback_role"] for c in res64["callbacks"]}
            self.assertTrue({"DialogProc", "ThreadProc", "TimerProc", "WindowProcStruct"}.issubset(roles64), roles64)

    def test_full_instruction_cross_validation_and_cfg_edges(self) -> None:
        exe = BENCH_BIN / "native_core_msvc_x64_release.exe"
        if not exe.is_file():
            self.skipTest("native_core_msvc_x64_release.exe not built")
        sp = BinaryAddressSpace.from_file(exe)
        cv = full_cross_validate_instructions(exe, sp, rizin_bin=self.cfg.tool_path("rizin"), max_exec_bytes=65536)
        self.assertEqual(cv["profile"], "FULL_CROSS_VALIDATION")
        self.assertEqual(cv["confirmed_mismatches_count"], 0, cv.get("confirmed_mismatches"))
        self.assertGreater(cv["matched_instructions"], 5000)

        cfg_res = extract_capstone_cfg_edges(sp, [{"rva": "0x1620", "size": 64, "is_external": False}])
        self.assertTrue(cfg_res["ok"])
        self.assertGreaterEqual(cfg_res["edge_counts"]["RETURN"], 1)

        # Non-contiguous function body (size < end - start + 1) must still decode tail jmp edge
        clang_exe = BENCH_BIN / "native_core_clang_x64_release.exe"
        if clang_exe.is_file():
            csp = BinaryAddressSpace.from_file(clang_exe)
            ccfg = extract_capstone_cfg_edges(csp, [{"rva": "0x1640", "end_address": "1400016c4", "size": 119, "is_external": False}])
            self.assertTrue(ccfg["ok"])
            self.assertGreaterEqual(ccfg["edge_counts"]["DIRECT_BRANCH"], 2)


if __name__ == "__main__":
    unittest.main()
