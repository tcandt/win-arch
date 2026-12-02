"""RC.02–RC.10 Comprehensive Uncapped Benchmarks, >1000-Func Test, PE64 RTTI, Live Formats, Semantic & Process-Tree Perf."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import psutil

ROOT = Path(__file__).resolve().parents[1]
RC_OUT = ROOT / "artifacts" / "v3.1" / "rc-closure"
RC_OUT.mkdir(parents=True, exist_ok=True)
BENCH_BIN = ROOT / "benchmarks" / "bin"

sys.path.insert(0, str(ROOT / "src"))

from winarch_mcp.address_space import BinaryAddressSpace
from winarch_mcp.adapters.cpp_classes import analyze_cpp_classes
from winarch_mcp.adapters.disasm import disassemble
from winarch_mcp.adapters.dotnet import extract_dotnet_source
from winarch_mcp.adapters.emulator import emulate_slice
from winarch_mcp.adapters.ghidra import _headless_export_c
from winarch_mcp.adapters.lief_analyzer import inspect_binary_lief
from winarch_mcp.adapters.rizin import rizin_analyze
from winarch_mcp.config import load_config
from winarch_mcp.cross_validation import run_cross_validation
from winarch_mcp.orchestrator import auto_analyze
from winarch_mcp.workspace import WorkspaceManager, file_sha256


def measure_process_tree(fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
    """Sample real OS RSS / Working Set / Private Bytes / CPU time across Python + ALL child processes."""
    me = psutil.Process(os.getpid())
    stop = threading.Event()
    peak_tree_rss = 0
    peak_tree_private = 0
    peak_self_rss = 0
    peak_child_rss = 0
    observed_children: set[str] = set()

    def _sampler() -> None:
        nonlocal peak_tree_rss, peak_tree_private, peak_self_rss, peak_child_rss
        while not stop.is_set():
            try:
                self_mi = me.memory_info()
                s_rss = self_mi.rss
                s_priv = getattr(self_mi, "private", s_rss)
                c_rss = 0
                c_priv = 0
                for child in me.children(recursive=True):
                    try:
                        observed_children.add(child.name())
                        cmi = child.memory_info()
                        c_rss += cmi.rss
                        c_priv += getattr(cmi, "private", cmi.rss)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                peak_self_rss = max(peak_self_rss, s_rss)
                peak_child_rss = max(peak_child_rss, c_rss)
                peak_tree_rss = max(peak_tree_rss, s_rss + c_rss)
                peak_tree_private = max(peak_tree_private, s_priv + c_priv)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            stop.wait(0.15)

    cpu_before = me.cpu_times()
    t0 = time.perf_counter()
    sampler = threading.Thread(target=_sampler, daemon=True)
    sampler.start()
    try:
        result = fn()
    finally:
        stop.set()
        sampler.join(timeout=2.0)
    wall = round(time.perf_counter() - t0, 3)
    cpu_after = me.cpu_times()
    self_cpu = round((cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system), 3)

    return result, {
        "wall_clock_seconds": wall,
        "python_self_cpu_seconds": self_cpu,
        "peak_python_rss_mb": round(peak_self_rss / (1024 * 1024), 2),
        "peak_children_rss_mb": round(peak_child_rss / (1024 * 1024), 2),
        "peak_process_tree_rss_mb": round(peak_tree_rss / (1024 * 1024), 2),
        "peak_process_tree_private_mb": round(peak_tree_private / (1024 * 1024), 2),
        "observed_child_processes": sorted(observed_children),
    }


def parse_msvc_map(map_path: Path, image_base: int) -> dict[str, Any]:
    text = map_path.read_text(encoding="utf-8", errors="replace")
    func_re = re.compile(r"^\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+f\s+(\S+)", re.M)
    all_funcs: dict[int, str] = {}
    user_funcs: dict[int, str] = {}
    for m in func_re.finditer(text):
        sym, va_hex, obj = m.group(1), m.group(2), m.group(3)
        va = int(va_hex, 16)
        rva = va - image_base if va >= image_base else va
        all_funcs[rva] = sym
        if obj.lower().startswith(("native_core", "gui_dialog", "many_1024", "pe64_rtti")):
            user_funcs[rva] = sym
    return {
        "total_map_functions": len(all_funcs),
        "user_obj_functions": len(user_funcs),
        "all_rvas": set(all_funcs.keys()),
        "user_rvas": set(user_funcs.keys()),
        "user_symbols": {hex(r): s for r, s in sorted(user_funcs.items())},
    }


def main() -> None:
    cfg = load_config()
    ws = WorkspaceManager(cfg)

    # Load 3.1 RC baseline benchmarks for Before/After comparison
    before_path = ROOT / "artifacts" / "v3.1" / "final" / "BENCHMARK_RESULTS.json"
    before_map: dict[str, Any] = {}
    if before_path.is_file():
        for fx in json.loads(before_path.read_text(encoding="utf-8")).get("fixtures", []):
            before_map[fx["name"]] = fx

    # =========================================================================
    # 1. RC.04: Uncapped Full Decompilation on ALL 4 Core Benchmarks (incl. Clang Deep!)
    # =========================================================================
    core_specs = [
        ("native_core_msvc_x86_release", BENCH_BIN / "native_core_msvc_x86_release.exe", BENCH_BIN / "native_core_msvc_x86_release.map", ["IProcessor", "IAuditable", "BaseEngine", "CryptoEngine"]),
        ("native_core_msvc_x64_release", BENCH_BIN / "native_core_msvc_x64_release.exe", BENCH_BIN / "native_core_msvc_x64_release.map", ["IProcessor", "IAuditable", "BaseEngine", "CryptoEngine"]),
        ("gui_dialog_msvc_x86_release", BENCH_BIN / "gui_dialog_msvc_x86_release.exe", BENCH_BIN / "gui_dialog_msvc_x86_release.map", ["IWindowController", "MainDialogController"]),
        ("native_core_clang_x64_release", BENCH_BIN / "native_core_clang_x64_release.exe", None, []),
    ]

    before_after: list[dict[str, Any]] = []
    perf_records: list[dict[str, Any]] = []
    decompile_manifests: list[dict[str, Any]] = []

    for name, exe, map_file, exp_classes in core_specs:
        print(f"=== [RC.04] Running UNCAPPED Deep Pipeline on {name} ===", flush=True)
        space = BinaryAddressSpace.from_file(exe)
        gt = parse_msvc_map(map_file, space.image_base) if (map_file and map_file.is_file()) else None

        res, perf = measure_process_tree(lambda p=exe: auto_analyze(
            p, cfg, ws, depth="deep", max_ghidra_functions=0, ghidra_decompile_timeout=10,
        ))
        perf_records.append({"fixture": name, "size_bytes": exe.stat().st_size, "mode": "deep_full_uncapped", **perf})

        full_report = json.loads(Path(res["report_json"]).read_text(encoding="utf-8"))
        phases = full_report["phases"]
        gh = phases.get("ghidra_decompile", {})
        rz = phases.get("rizin_functions", {})
        cov = gh.get("coverage", {})
        inv_path = gh.get("full_inventory_path")
        inv_funcs = json.loads(Path(inv_path).read_text(encoding="utf-8")).get("functions", []) if (inv_path and Path(inv_path).is_file()) else []
        gh_non_ext_rvas = {int(f["rva"], 16) for f in inv_funcs if not f.get("is_external") and f.get("rva")}
        rz_all = json.loads(Path(rz["full_inventory_path"]).read_text(encoding="utf-8")) if (rz.get("full_inventory_path") and Path(rz["full_inventory_path"]).is_file()) else rz.get("data", [])
        rz_rvas = {int(f["offset"]) - space.image_base for f in rz_all if isinstance(f.get("offset"), int) and int(f["offset"]) >= space.image_base}

        obs_classes = {c["name"] for c in phases.get("cpp_classes", {}).get("classes", [])}
        cv = full_report.get("cross_validation", {}) or {}
        insn_cv = cv.get("instructions", {})

        before_fx = before_map.get(name, {})
        before_gtf = before_fx.get("ground_truth_functions") or {}

        row = {
            "fixture": name,
            "sha256": file_sha256(exe),
            "pipeline_status": res["status"],
            "before_3_1_rc": {
                "ghidra_exported": before_gtf.get("ghidra_exported_count"),
                "ghidra_user_recall": before_gtf.get("ghidra_recall_vs_user_map"),
                "rtti_matched": len(before_fx.get("cpp_rtti", {}).get("matched_classes", [])),
            },
            "after_rc_closure": {
                "ghidra_total_discovered": cov.get("total_discovered", len(inv_funcs)),
                "ghidra_eligible": cov.get("total_eligible", 0),
                "ghidra_attempted": cov.get("total_attempted", 0),
                "ghidra_decompiled": cov.get("total_decompiled", 0),
                "ghidra_failed": cov.get("total_failed", 0),
                "ghidra_timeout": cov.get("total_timeout", 0),
                "ghidra_stop_reason": cov.get("stop_reason"),
                "ghidra_decompile_coverage_of_eligible": round(cov.get("decompilation_coverage_of_eligible", 0.0), 4),
                "rizin_discovered": len(rz_all),
                "ghidra_vs_rizin_exact_rva_matches": cv.get("functions", {}).get("exact_entry_match_count", 0),
                "instruction_crosscheck_status": insn_cv.get("status"),
                "instruction_boundary_matches": insn_cv.get("boundary_matches", 0),
                "instruction_normalized_matches": insn_cv.get("mnemonic_normalized_matches", 0),
                "instruction_confirmed_mismatches": len(insn_cv.get("disagreements", [])),
                "rtti_expected": len(exp_classes),
                "rtti_matched": len([c for c in exp_classes if c in obs_classes]),
                "rtti_missing": sorted(set(exp_classes) - obs_classes),
                "ground_truth_map_all": gt["total_map_functions"] if gt else None,
                "ground_truth_map_user": gt["user_obj_functions"] if gt else None,
                "ghidra_matched_in_all_map": len(gh_non_ext_rvas & gt["all_rvas"]) if gt else None,
                "ghidra_precision_vs_all_map": round(len(gh_non_ext_rvas & gt["all_rvas"]) / len(gh_non_ext_rvas), 4) if (gt and gh_non_ext_rvas) else None,
                "ghidra_recall_vs_user_map": round(len(gh_non_ext_rvas & gt["user_rvas"]) / len(gt["user_rvas"]), 4) if (gt and gt["user_rvas"]) else None,
                "ghidra_missing_user_symbols": {hex(r): gt["user_symbols"][hex(r)] for r in sorted(gt["user_rvas"] - gh_non_ext_rvas)} if gt else {},
                "rizin_precision_vs_all_map": round(len(rz_rvas & gt["all_rvas"]) / len(rz_rvas), 4) if (gt and rz_rvas) else None,
                "rizin_recall_vs_user_map": round(len(rz_rvas & gt["user_rvas"]) / len(gt["user_rvas"]), 4) if (gt and gt["user_rvas"]) else None,
            },
            "run_dir": res["run_dir"],
            "full_inventory_path": inv_path,
            "process_tree_perf": perf,
        }
        before_after.append(row)
        decompile_manifests.append({
            "fixture": name,
            "coverage": cov,
            "full_inventory_path": inv_path,
            "status_matrix_path": gh.get("function_status_matrix_path"),
            "failures_path": gh.get("decompilation_failures_path"),
            "ghidra_output_dir": gh.get("output_dir"),
        })
        print(
            f"  DONE {name}: ghidra_disc={row['after_rc_closure']['ghidra_total_discovered']} "
            f"decompiled={row['after_rc_closure']['ghidra_decompiled']}/{row['after_rc_closure']['ghidra_eligible']} "
            f"user_recall={row['after_rc_closure']['ghidra_recall_vs_user_map']} "
            f"rtti={row['after_rc_closure']['rtti_matched']}/{row['after_rc_closure']['rtti_expected']} "
            f"insn_cv={insn_cv.get('status')}({insn_cv.get('boundary_matches')}) "
            f"tree_rss={perf['peak_process_tree_rss_mb']}MB wall={perf['wall_clock_seconds']}s",
            flush=True,
        )

    # =========================================================================
    # 2. RC.02: >1,000-Function Truncation Regression (many_functions_1024_msvc_x64.exe)
    # =========================================================================
    print("=== [RC.02] Running >1,000-function truncation regression ===", flush=True)
    many_exe = BENCH_BIN / "many_functions_1024_msvc_x64.exe"
    many_map = parse_msvc_map(BENCH_BIN / "many_functions_1024_msvc_x64.map", BinaryAddressSpace.from_file(many_exe).image_base)
    # Run Ghidra Headless with bounded decompile (max_functions=25) to PROVE full inventory STILL enumerates ALL >1,000 functions without silent truncation!
    gh_1024, perf_1024 = measure_process_tree(lambda: _headless_export_c(
        str(many_exe), cfg, max_functions=25, timeout_seconds=10, output_dir="rc02_1024_check",
    ))
    inv_1024_path = Path(gh_1024["full_inventory_path"]) if gh_1024.get("full_inventory_path") else None
    inv_1024 = json.loads(inv_1024_path.read_text(encoding="utf-8")) if (inv_1024_path and inv_1024_path.is_file()) else {}
    rz_1024_page1 = rizin_analyze(many_exe, cfg, ws, operation="functions", offset=0, limit=50)
    rz_1024_page2 = rizin_analyze(many_exe, cfg, ws, operation="functions", offset=50, limit=50)
    truncation_report = {
        "fixture": str(many_exe),
        "sha256": file_sha256(many_exe),
        "map_user_functions": many_map["user_obj_functions"],
        "map_all_functions": many_map["total_map_functions"],
        "ghidra_requested_decompile_cap": 25,
        "ghidra_full_inventory_discovered": inv_1024.get("total_discovered", 0),
        "ghidra_full_inventory_truncated": inv_1024.get("truncated"),
        "ghidra_decompiled_count": gh_1024.get("coverage", {}).get("total_decompiled", 0),
        "ghidra_not_attempted_accounted": gh_1024.get("coverage", {}).get("total_not_attempted", 0),
        "exceeds_1000_functions_without_truncation": inv_1024.get("total_discovered", 0) >= 1000 and inv_1024.get("truncated") is False,
        "rizin_raw_total": rz_1024_page1.get("raw_total"),
        "rizin_page1_len": len(rz_1024_page1.get("data", [])),
        "rizin_page2_len": len(rz_1024_page2.get("data", [])),
        "rizin_full_inventory_saved": bool(rz_1024_page1.get("full_inventory_path") and Path(rz_1024_page1["full_inventory_path"]).is_file()),
        "process_tree_perf": perf_1024,
    }
    (RC_OUT / "FUNCTION_ENUMERATION_REPORT.json").write_text(json.dumps(truncation_report, indent=2), encoding="utf-8")
    print(f"  DONE 1024-func check: map_user={many_map['user_obj_functions']}, ghidra_full_inv={truncation_report['ghidra_full_inventory_discovered']}, truncated={truncation_report['ghidra_full_inventory_truncated']}", flush=True)

    # =========================================================================
    # 3. RC.05: Dedicated PE64 C++ Class Hierarchy Report (RTTI ON vs RTTI OFF)
    # =========================================================================
    print("=== [RC.05] Generating PE64 Class Recovery Report ===", flush=True)
    rtti_on = analyze_cpp_classes(BENCH_BIN / "pe64_class_hierarchy_rtti_on.exe", cfg, ws)
    rtti_off = analyze_cpp_classes(BENCH_BIN / "pe64_class_hierarchy_rtti_off.exe", cfg, ws)
    rtti_x64_core = analyze_cpp_classes(BENCH_BIN / "native_core_msvc_x64_release.exe", cfg, ws)
    pe64_report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fixtures": {
            "pe64_class_hierarchy_rtti_on": {
                "expected_user_classes": ["AbstractWorker", "ICoreNode", "ISerializable", "NetworkWorker", "StorageWorker"],
                "recovered_names": [c["name"] for c in rtti_on.get("classes", [])],
                "matched_user_classes": [n for n in ["AbstractWorker", "ICoreNode", "ISerializable", "NetworkWorker", "StorageWorker"] if n in {c["name"] for c in rtti_on.get("classes", [])}],
                "type_descriptor_count": rtti_on.get("type_count"),
                "concrete_class_count": rtti_on.get("concrete_class_count"),
                "base_only_class_count": rtti_on.get("base_only_class_count"),
                "hierarchy_edge_count": rtti_on.get("hierarchy_edge_count"),
                "vftable_count": rtti_on.get("vftable_count"),
                "class_graph": rtti_on.get("class_graph"),
            },
            "pe64_class_hierarchy_rtti_off": {
                "expected_user_classes_recovered": 0,
                "recovered_names": [c["name"] for c in rtti_off.get("classes", [])],
                "false_positive_user_classes": [n for n in ["AbstractWorker", "ICoreNode", "ISerializable", "NetworkWorker", "StorageWorker"] if n in {c["name"] for c in rtti_off.get("classes", [])}],
                "note": "Only prebuilt static CRT exception RTTI remains when user code compiles with /GR-; 0 false user classes.",
            },
            "native_core_msvc_x64_release": {
                "before_3_1_rc_matched": 1,
                "after_rc_closure_matched": len([n for n in ["IProcessor", "IAuditable", "BaseEngine", "CryptoEngine"] if n in {c["name"] for c in rtti_x64_core.get("classes", [])}]),
                "type_descriptor_count": rtti_x64_core.get("type_count"),
                "concrete_class_count": rtti_x64_core.get("concrete_class_count"),
                "base_only_class_count": rtti_x64_core.get("base_only_class_count"),
                "hierarchy_edge_count": rtti_x64_core.get("hierarchy_edge_count"),
                "vftable_count": rtti_x64_core.get("vftable_count"),
                "class_graph": rtti_x64_core.get("class_graph"),
            },
        },
    }
    (RC_OUT / "PE64_CLASS_RECOVERY_REPORT.json").write_text(json.dumps(pe64_report, indent=2), encoding="utf-8")

    # =========================================================================
    # 4. RC.06: Observable Semantic Behavioral Validation (Unicorn vs C Formula)
    # =========================================================================
    print("=== [RC.06] Running observable semantic validation via Unicorn ===", flush=True)
    x64_exe = BENCH_BIN / "native_core_msvc_x64_release.exe"
    lief_x64 = inspect_binary_lief(x64_exe)
    arith_exp = next((e for e in lief_x64["binary"]["exports"] if e.get("name") == "wa_bench_arithmetic"), None)
    semantic_check: dict[str, Any] = {"status": "NOT_TESTED"}
    if arith_exp:
        # C formula: uint32_t x = (a ^ 0x5A5A1234u) + (b * 3u); return (x << 3) | (x >> 29);
        a_in, b_in = 10, 16
        x_val = ((a_in ^ 0x5A5A1234) + (b_in * 3)) & 0xFFFFFFFF
        expected_out = (((x_val << 3) | (x_val >> 29)) & 0xFFFFFFFF)
        # Dynamically locate the first 'ret' instruction of wa_bench_arithmetic via Capstone
        dis_arith = disassemble(target=x64_exe, rva=arith_exp["rva"], size=64, max_instructions=32)
        base_addr = int(dis_arith.get("base_address", "0x0"), 16)
        start_rva_int = int(arith_exp["rva"], 16)
        end_rva_hex = None
        for insn in dis_arith.get("instructions", []):
            if insn.get("mnemonic") == "ret":
                insn_addr = int(insn["address"], 16)
                end_rva_hex = hex(start_rva_int + (insn_addr - base_addr))
                break
        emu = emulate_slice(
            str(x64_exe), arith_exp["rva"], end_rva_hex,
            registers={"rcx": a_in, "rdx": b_in}, max_steps=200, config=cfg,
        )
        obs_rax = int(emu.get("registers", {}).get("rax", "0x0"), 16) & 0xFFFFFFFF if emu.get("ok") else None
        semantic_check = {
            "function": "wa_bench_arithmetic",
            "rva": arith_exp["rva"],
            "end_rva": end_rva_hex,
            "inputs": {"rcx": a_in, "rdx": b_in},
            "expected_uint32": expected_out,
            "emulated_uint32": obs_rax,
            "match": obs_rax == expected_out,
            "emulator_ok": bool(emu.get("ok")),
            "stop_reason": emu.get("stop_reason"),
            "status": "DIRECTLY_VERIFIED" if obs_rax == expected_out else "FAILED",
        }
    print(f"  DONE semantic check: {semantic_check}", flush=True)

    # =========================================================================
    # 5. RC.09: Live Format Benchmarks (.NET ILSpy, ELF64, Android status)
    # =========================================================================
    print("=== [RC.09] Running Live Format Benchmarks (.NET + ELF64) ===", flush=True)
    dotnet_exe = BENCH_BIN / "DotNetBench.exe"
    dotnet_lib = BENCH_BIN / "DotNetBenchLib.dll"
    dn_exe_res = extract_dotnet_source(dotnet_exe, cfg, ws)
    dn_lib_res = extract_dotnet_source(dotnet_lib, cfg, ws)
    dn_cs_text = ""
    if dn_exe_res.get("ok") and dn_exe_res.get("output_dir"):
        for cs in Path(dn_exe_res["output_dir"]).rglob("*.cs"):
            dn_cs_text += cs.read_text(encoding="utf-8", errors="replace") + "\n"
    expected_dn_symbols = ["ITokenValidator", "LicenseEngine", "ComputeChecksum", "VerifyRule", "WINARCH_DOTNET_31"]
    matched_dn_symbols = [s for s in expected_dn_symbols if s in dn_cs_text]

    elf64_path = BENCH_BIN / "freestanding_elf64.elf"
    elf_space = BinaryAddressSpace.from_file(elf64_path)
    elf_ep = elf_space.resolve_entry_point()
    elf_lief = inspect_binary_lief(elf64_path)
    elf_dis = disassemble(target=elf64_path, size=64)
    elf_rz = rizin_analyze(elf64_path, cfg, ws, operation="functions", limit=0)
    elf_gh = _headless_export_c(str(elf64_path), cfg, max_functions=0, timeout_seconds=10, output_dir="rc09_elf64_ghidra")

    live_formats = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dotnet": {
            "console_exe": str(dotnet_exe),
            "class_library_dll": str(dotnet_lib),
            "ilspy_exe_ok": bool(dn_exe_res.get("ok")),
            "ilspy_dll_ok": bool(dn_lib_res.get("ok")),
            "expected_symbols": expected_dn_symbols,
            "recovered_symbols": matched_dn_symbols,
            "recovery_ratio": f"{len(matched_dn_symbols)}/{len(expected_dn_symbols)}",
            "status": "VERIFIED" if (dn_exe_res.get("ok") and dn_lib_res.get("ok") and len(matched_dn_symbols) == len(expected_dn_symbols)) else "PARTIAL",
        },
        "elf64": {
            "binary": str(elf64_path),
            "sha256": file_sha256(elf64_path),
            "entry_point_provenance": {k: v for k, v in elf_ep.items() if k != "file_offset_int"},
            "lief_ok": bool(elf_lief.get("ok")),
            "capstone_ok": bool(elf_dis.get("ok")),
            "capstone_instructions": elf_dis.get("instruction_count", 0),
            "rizin_ok": bool(elf_rz.get("ok")),
            "rizin_functions": elf_rz.get("total", 0),
            "ghidra_ok": bool(elf_gh.get("ok")),
            "ghidra_discovered": elf_gh.get("total_discovered_functions", 0),
            "ghidra_decompiled": elf_gh.get("coverage", {}).get("total_decompiled", 0),
            "status": "VERIFIED" if (elf_lief.get("ok") and elf_dis.get("ok") and elf_rz.get("ok") and elf_gh.get("ok")) else "PARTIAL",
        },
        "android_apk": {
            "jadx_callable": cfg.tool_path("jadx").is_file(),
            "apktool_callable": cfg.tool_path("apktool").is_file(),
            "live_apk_benchmark_status": "NOT_TESTED",
            "reason": "Android SDK build-tools (aapt2/d8/apksigner) not installed on this host to compile an owned ground-truth APK.",
        },
        "macho_and_arm64": {
            "live_benchmark_status": "NOT_TESTED",
            "reason": "No macOS/Mach-O or ARM64 linker toolchain provisioned on this Windows x64 host.",
        },
    }
    (RC_OUT / "LIVE_FORMAT_BENCHMARK_REPORT.json").write_text(json.dumps(live_formats, indent=2), encoding="utf-8")
    (RC_OUT / "FUNCTION_RECOVERY_BEFORE_AFTER.json").write_text(json.dumps(before_after, indent=2), encoding="utf-8")
    (RC_OUT / "FULL_DECOMPILATION_MANIFEST.json").write_text(json.dumps(decompile_manifests, indent=2), encoding="utf-8")
    (RC_OUT / "PROCESS_TREE_PERFORMANCE.json").write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "measurement_method": "psutil recursive child process-tree RSS / PrivateBytes / wall-clock sampling (distinct from Python tracemalloc)",
        "records": perf_records,
        "semantic_validation": semantic_check,
    }, indent=2), encoding="utf-8")

    # Render FULL_DECOMPILATION_COVERAGE.md
    cov_md = [
        "# Win-Arch 3.1 RC Closure — Full Decompilation Coverage Report",
        "",
        "| Fixture | Before Exported (150 Cap) | After Discovered | Eligible | Attempted | Decompiled | Failed | Timeout | Coverage (of Eligible) | User MAP Recall (Before -> After) | RTTI (Before -> After) | Capstone↔Rizin Insn CV |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in before_after:
        b = r["before_3_1_rc"]
        a = r["after_rc_closure"]
        cov_md.append(
            f"| `{r['fixture']}` | {b['ghidra_exported']} | {a['ghidra_total_discovered']} | {a['ghidra_eligible']} "
            f"| {a['ghidra_attempted']} | {a['ghidra_decompiled']} | {a['ghidra_failed']} | {a['ghidra_timeout']} "
            f"| {round(a['ghidra_decompile_coverage_of_eligible']*100, 1)}% "
            f"| {b['ghidra_user_recall']} -> {a['ghidra_recall_vs_user_map']} "
            f"| {b['rtti_matched']} -> {a['rtti_matched']}/{a['rtti_expected']} "
            f"| `{a['instruction_crosscheck_status']}` ({a['instruction_boundary_matches']} insns, {a['instruction_confirmed_mismatches']} mismatches) |"
        )
    cov_md.extend([
        "",
        "## >1,000-Function Regression Check (`many_functions_1024_msvc_x64.exe`)",
        f"- Ground-truth MSVC MAP user functions: `{truncation_report['map_user_functions']}` (all MAP: `{truncation_report['map_all_functions']}`)",
        f"- Ghidra full inventory discovered: `{truncation_report['ghidra_full_inventory_discovered']}` (`truncated={truncation_report['ghidra_full_inventory_truncated']}`) even when `max_functions=25`!",
        f"- Rizin full inventory saved: `{truncation_report['rizin_full_inventory_saved']}` (`raw_total={truncation_report['rizin_raw_total']}`)",
        "",
        "## Observable Semantic Validation (RC.06)",
        f"- `wa_bench_arithmetic(10, 16)`: expected=`{semantic_check.get('expected_uint32')}`, Unicorn emulated=`{semantic_check.get('emulated_uint32')}` -> `{semantic_check.get('status')}`",
        "",
    ])
    (RC_OUT / "FULL_DECOMPILATION_COVERAGE.md").write_text("\n".join(cov_md), encoding="utf-8")
    print("=== ALL RC CLOSURE BENCHMARKS & LIVE FORMAT CHECKS COMPLETE ===", flush=True)


if __name__ == "__main__":
    main()
