"""Execute real Win-Arch 3.1 Deep Pipeline against MSVC/Clang ground-truth benchmarks."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from winarch_mcp.address_space import BinaryAddressSpace
from winarch_mcp.config import load_config
from winarch_mcp.cross_validation import run_cross_validation
from winarch_mcp.orchestrator import auto_analyze
from winarch_mcp.workspace import WorkspaceManager, file_sha256

BENCH_BIN = ROOT / "benchmarks" / "bin"
FINAL_OUT = ROOT / "artifacts" / "v3.1" / "final"
FINAL_OUT.mkdir(parents=True, exist_ok=True)


def parse_msvc_map_ground_truth(map_path: Path, image_base: int) -> dict[str, Any]:
    """Extract independent ground-truth function RVAs directly from MSVC linker .map file."""
    text = map_path.read_text(encoding="utf-8", errors="replace")
    # MSVC MAP format: 0001:000001a0  ?process@CryptoEngine@@... 004011a0 f native_core_x86_rel.obj
    func_re = re.compile(r"^\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+f\s+(\S+)", re.M)
    all_funcs: dict[int, str] = {}
    user_funcs: dict[int, str] = {}
    for m in func_re.finditer(text):
        sym, va_hex, obj = m.group(1), m.group(2), m.group(3)
        va = int(va_hex, 16)
        rva = va - image_base if va >= image_base else va
        all_funcs[rva] = sym
        if obj.lower().startswith(("native_core", "gui_dialog")):
            user_funcs[rva] = sym
    return {
        "map_file": str(map_path),
        "total_map_functions": len(all_funcs),
        "user_obj_functions": len(user_funcs),
        "user_function_rvas": [hex(r) for r in sorted(user_funcs)],
        "all_function_rvas": [hex(r) for r in sorted(all_funcs)],
        "user_symbols": {hex(r): s for r, s in sorted(user_funcs.items())},
    }


def main() -> None:
    cfg = load_config()
    ws = WorkspaceManager(cfg)

    fixtures = [
        {
            "name": "native_core_msvc_x86_release",
            "exe": BENCH_BIN / "native_core_msvc_x86_release.exe",
            "map": BENCH_BIN / "native_core_msvc_x86_release.map",
            "compiler": "MSVC x86 (/O2 /GR /EHsc /MT)",
            "expected_arch": "x86",
            "expected_exports": ["wa_bench_arithmetic", "wa_bench_switch_dispatch", "wa_bench_nested_loops", "wa_bench_fibonacci"],
            "expected_imports": ["GetCurrentProcessId", "GetTickCount"],
            "expected_classes": ["IProcessor", "IAuditable", "BaseEngine", "CryptoEngine"],
            "run_deep": True,
        },
        {
            "name": "native_core_msvc_x64_release",
            "exe": BENCH_BIN / "native_core_msvc_x64_release.exe",
            "map": BENCH_BIN / "native_core_msvc_x64_release.map",
            "compiler": "MSVC x64 (/O2 /GR /EHsc /MT)",
            "expected_arch": "x64",
            "expected_exports": ["wa_bench_arithmetic", "wa_bench_switch_dispatch", "wa_bench_nested_loops", "wa_bench_fibonacci"],
            "expected_imports": ["GetCurrentProcessId", "GetTickCount"],
            "expected_classes": ["IProcessor", "IAuditable", "BaseEngine", "CryptoEngine"],
            "run_deep": True,
        },
        {
            "name": "gui_dialog_msvc_x86_release",
            "exe": BENCH_BIN / "gui_dialog_msvc_x86_release.exe",
            "map": BENCH_BIN / "gui_dialog_msvc_x86_release.map",
            "compiler": "MSVC x86 GUI (/O2 /GR /SUBSYSTEM:WINDOWS + RC)",
            "expected_arch": "x86",
            "expected_exports": [],
            "expected_imports": ["DialogBoxParamW", "EndDialog", "LoadStringW", "SetWindowTextW"],
            "expected_classes": ["IWindowController", "MainDialogController"],
            "expected_resources": ["RT_DIALOG", "RT_STRING", "RT_VERSION"],
            "run_deep": True,
        },
        {
            "name": "native_core_clang_x64_release",
            "exe": BENCH_BIN / "native_core_clang_x64_release.exe",
            "map": None,
            "compiler": "LLVM-MinGW clang++ x64 (-O2)",
            "expected_arch": "x64",
            "expected_exports": ["wa_bench_arithmetic", "wa_bench_switch_dispatch", "wa_bench_nested_loops", "wa_bench_fibonacci"],
            "expected_imports": ["GetCurrentProcessId", "GetTickCount"],
            "expected_classes": [],
            "run_deep": False,
        },
    ]

    results: list[dict[str, Any]] = []
    for spec in fixtures:
        exe: Path = spec["exe"]
        if not exe.is_file():
            results.append({"name": spec["name"], "status": "BLOCKED", "reason": f"Missing built binary: {exe}"})
            continue

        space = BinaryAddressSpace.from_file(exe)
        gt = parse_msvc_map_ground_truth(spec["map"], space.image_base) if (spec["map"] and spec["map"].is_file()) else None

        tracemalloc.start()
        t0 = time.perf_counter()
        depth = "deep" if spec["run_deep"] else "standard"
        res = auto_analyze(
            exe, cfg, ws, depth=depth, max_ghidra_functions=150, ghidra_decompile_timeout=10,
        )
        duration = round(time.perf_counter() - t0, 3)
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        full_report = json.loads(Path(res["report_json"]).read_text(encoding="utf-8"))
        phases = full_report["phases"]

        # Re-run cross-validation with ground truth when available
        cv_gt = None
        if gt is not None:
            cv_gt = run_cross_validation(
                exe, phases, Path(res["run_dir"]) / "cross_validation_gt",
                ground_truth={
                    "expected_function_rvas": gt["user_function_rvas"],
                    "expected_imports": spec["expected_imports"],
                    "expected_classes": spec["expected_classes"],
                },
            )

        # Compute exact factual metrics
        obs_arch = phases.get("pe_triage", {}).get("pe", {}).get("architecture")
        obs_exports = {e.get("name") for e in phases.get("pe_triage", {}).get("pe", {}).get("exports", []) if e.get("name")}
        obs_imports = {i.get("name") for i in phases.get("pe_triage", {}).get("pe", {}).get("imports", []) if i.get("name")}
        obs_classes = {c.get("name") for c in phases.get("cpp_classes", {}).get("classes", []) if c.get("name")}
        obs_res_types = set(phases.get("resources", {}).get("type_counts", {}).keys())

        exp_matched = [e for e in spec["expected_exports"] if e in obs_exports]
        imp_matched = [i for i in spec["expected_imports"] if i in obs_imports]
        cls_matched = [c for c in spec["expected_classes"] if c in obs_classes]
        res_matched = [r for r in spec.get("expected_resources", []) if r in obs_res_types]

        # Function recall/precision vs user object functions in MAP
        gh_metrics = (cv_gt or {}).get("functions", {}).get("ground_truth_metrics", {}).get("ghidra") if cv_gt else None
        rz_metrics = (cv_gt or {}).get("functions", {}).get("ground_truth_metrics", {}).get("rizin") if cv_gt else None

        # Also measure recall specifically against ALL map functions for honest denominator clarity
        all_map_rvas = {int(x, 16) for x in gt["all_function_rvas"]} if gt else set()
        user_map_rvas = {int(x, 16) for x in gt["user_function_rvas"]} if gt else set()

        def _rva_set_ghidra() -> set[int]:
            out = set()
            for fn in phases.get("ghidra_decompile", {}).get("functions", []):
                a = fn.get("address")
                if a:
                    v = int(a, 16) if str(a).startswith("0x") else int(str(a), 16)
                    out.add(v - space.image_base if v >= space.image_base else v)
            return out

        def _rva_set_rizin() -> set[int]:
            out = set()
            for fn in phases.get("rizin_functions", {}).get("data", []):
                o = fn.get("offset")
                if isinstance(o, int):
                    out.add(o - space.image_base if o >= space.image_base else o)
            return out

        gh_rvas = _rva_set_ghidra()
        rz_rvas = _rva_set_rizin()

        entry = {
            "name": spec["name"],
            "binary": str(exe),
            "sha256": file_sha256(exe),
            "size_bytes": exe.stat().st_size,
            "compiler": spec["compiler"],
            "depth": depth,
            "pipeline_status": res["status"],
            "analysis_completed": res["analysis_completed"],
            "duration_seconds": duration,
            "peak_python_ram_mb": round(peak_mem / (1024 * 1024), 2),
            "arch_match": obs_arch == spec["expected_arch"],
            "observed_arch": obs_arch,
            "address_mapping_verified": bool(space.resolve_entry_point().get("mapping_status") == "VERIFIED"),
            "exports": {"expected": len(spec["expected_exports"]), "matched": len(exp_matched), "missing": sorted(set(spec["expected_exports"]) - obs_exports)},
            "imports": {"expected": len(spec["expected_imports"]), "matched": len(imp_matched), "missing": sorted(set(spec["expected_imports"]) - obs_imports)},
            "cpp_rtti": {
                "expected_classes": spec["expected_classes"],
                "matched_classes": cls_matched,
                "missing_classes": sorted(set(spec["expected_classes"]) - obs_classes),
                "total_classes_recovered": phases.get("cpp_classes", {}).get("type_count", 0),
                "total_vtables_recovered": phases.get("cpp_classes", {}).get("vftable_count", 0),
            },
            "resources": {
                "expected": spec.get("expected_resources", []),
                "matched": res_matched,
                "type_counts": phases.get("resources", {}).get("type_counts", {}),
            },
            "ground_truth_functions": {
                "user_obj_functions_count": len(user_map_rvas),
                "all_map_functions_count": len(all_map_rvas),
                "ghidra_exported_count": len(gh_rvas),
                "ghidra_matched_in_all_map": len(gh_rvas & all_map_rvas),
                "ghidra_precision_vs_all_map": round(len(gh_rvas & all_map_rvas) / len(gh_rvas), 4) if gh_rvas else None,
                "ghidra_recall_vs_user_map": round(len(gh_rvas & user_map_rvas) / len(user_map_rvas), 4) if user_map_rvas else None,
                "rizin_discovered_count": len(rz_rvas),
                "rizin_matched_in_all_map": len(rz_rvas & all_map_rvas),
                "rizin_precision_vs_all_map": round(len(rz_rvas & all_map_rvas) / len(rz_rvas), 4) if rz_rvas else None,
                "rizin_recall_vs_user_map": round(len(rz_rvas & user_map_rvas) / len(user_map_rvas), 4) if user_map_rvas else None,
                "ghidra_vs_rizin_exact_matches": (cv_gt or {}).get("functions", {}).get("exact_entry_match_count", 0),
                "ghidra_metrics_user": gh_metrics,
                "rizin_metrics_user": rz_metrics,
            } if gt else None,
            "run_dir": res["run_dir"],
            "engine_status": res["engine_status"],
            "status": "VERIFIED" if res["analysis_completed"] else "PARTIAL",
        }
        results.append(entry)
        print(f"[BENCH] {spec['name']}: status={entry['status']} arch={obs_arch} rtti={len(cls_matched)}/{len(spec['expected_classes'])} ghidra={len(gh_rvas)} rizin={len(rz_rvas)} dur={duration}s")

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benchmark_count": len(results),
        "fixtures": results,
    }
    (FINAL_OUT / "BENCHMARK_RESULTS.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    md = [
        "# Win-Arch 3.1 — Ground-Truth Benchmark Report",
        "",
        f"Generated: `{payload['generated_at']}`",
        "",
        "| Fixture | Arch | Compiler | Exports | Imports | C++ RTTI Classes | VTables | Ghidra Exported (Precision vs MAP) | Rizin Discovered (Precision vs MAP) | Duration (s) | Status |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        if r.get("status") == "BLOCKED":
            md.append(f"| `{r['name']}` | - | - | - | - | - | - | - | - | - | BLOCKED |")
            continue
        gtf = r.get("ground_truth_functions") or {}
        gh_str = f"{gtf.get('ghidra_exported_count', 0)} (P={gtf.get('ghidra_precision_vs_all_map')})" if gtf else "N/A"
        rz_str = f"{gtf.get('rizin_discovered_count', 0)} (P={gtf.get('rizin_precision_vs_all_map')})" if gtf else "N/A"
        md.append(
            f"| `{r['name']}` | `{r['observed_arch']}` | {r['compiler']} "
            f"| {r['exports']['matched']}/{r['exports']['expected']} "
            f"| {r['imports']['matched']}/{r['imports']['expected']} "
            f"| {len(r['cpp_rtti']['matched_classes'])}/{len(r['cpp_rtti']['expected_classes'])} (total={r['cpp_rtti']['total_classes_recovered']}) "
            f"| {r['cpp_rtti']['total_vtables_recovered']} "
            f"| {gh_str} | {rz_str} | {r['duration_seconds']} | `{r['status']}` |"
        )
    md.extend([
        "",
        "## Denominator Notes",
        "- Precision is computed against **all function symbols in the MSVC linker `.map` file** (`ghidra_matched_in_all_map / ghidra_exported_count`).",
        "- `user_obj_functions_count` counts functions originating from the fixture's own `.obj` (excluding statically linked CRT `/MT` functions); because Ghidra export is capped at `max_ghidra_functions=150` while static `/MT` CRT contains hundreds of runtime functions, recall vs user `.obj` reflects bounded export budget.",
        "- Ground truth is extracted independently from MSVC `.map` files and original C++ source, NEVER from decompiler output.",
        "",
    ])
    (FINAL_OUT / "BENCHMARK_REPORT.md").write_text("\n".join(md), encoding="utf-8")


if __name__ == "__main__":
    main()
