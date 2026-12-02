"""FQ.06 — Full-Scope Instruction, CFG, and Function-Range Cross-Validation (SAMPLE vs FULL)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "artifacts" / "v3.1" / "final-quality-gate"
OUT_DIR.mkdir(parents=True, exist_ok=True)
BENCH_BIN = ROOT / "benchmarks" / "bin"

sys.path.insert(0, str(ROOT / "src"))

from winarch_mcp.adapters.disasm import disassemble
from winarch_mcp.adapters.ghidra import _headless_export_c
from winarch_mcp.adapters.rizin import rizin_analyze
from winarch_mcp.address_space import BinaryAddressSpace
from winarch_mcp.config import load_config
from winarch_mcp.cross_validation.cfg import cross_validate_cfg
from winarch_mcp.cross_validation.functions import cross_validate_functions
from winarch_mcp.cross_validation.instructions import (
    cross_validate_instructions,
    full_cross_validate_instructions,
)
from winarch_mcp.workspace import WorkspaceManager


def main() -> None:
    cfg = load_config()
    ws = WorkspaceManager(cfg)
    rizin_bin = cfg.tool_path("rizin")

    targets = [
        ("native_core_msvc_x86_release", BENCH_BIN / "native_core_msvc_x86_release.exe"),
        ("native_core_msvc_x64_release", BENCH_BIN / "native_core_msvc_x64_release.exe"),
        ("gui_dialog_msvc_x86_release", BENCH_BIN / "gui_dialog_msvc_x86_release.exe"),
        ("native_core_clang_x64_release", BENCH_BIN / "native_core_clang_x64_release.exe"),
        ("gui_arch_msvc_x64_release", BENCH_BIN / "gui_arch_msvc_x64_release.exe"),
    ]

    full_insn_results: dict[str, Any] = {}
    sample_insn_results: dict[str, Any] = {}
    cfg_results: dict[str, Any] = {}
    fn_range_results: dict[str, Any] = {}
    disagreements_all: list[dict[str, Any]] = []
    coverage_summary: list[dict[str, Any]] = []

    for name, exe in targets:
        print(f"=== [FQ.06] Cross-validating {name} ===", flush=True)
        sp = BinaryAddressSpace.from_file(exe)
        cap_entry = disassemble(target=exe, size=128, max_instructions=64)
        ep_va = cap_entry.get("base_address")
        rz_entry = rizin_analyze(exe, cfg, ws, operation="disasm_n", address=ep_va, limit=0) if ep_va else {}
        rz_funcs = rizin_analyze(exe, cfg, ws, operation="functions", limit=0)
        gh_res = _headless_export_c(str(exe), cfg, max_functions=0, timeout_seconds=10, output_dir=f"fq06_{name}")

        inv_funcs: list[dict[str, Any]] = []
        if gh_res.get("full_inventory_path") and Path(gh_res["full_inventory_path"]).is_file():
            inv_funcs = json.loads(Path(gh_res["full_inventory_path"]).read_text(encoding="utf-8")).get("functions", [])

        phases = {
            "entry_disasm": cap_entry,
            "rizin_entry_disasm": rz_entry,
            "rizin_functions": rz_funcs,
            "ghidra_decompile": gh_res,
        }

        rz_inv_funcs: list[dict[str, Any]] = []
        if rz_funcs.get("full_inventory_path") and Path(rz_funcs["full_inventory_path"]).is_file():
            rz_inv_funcs = json.loads(Path(rz_funcs["full_inventory_path"]).read_text(encoding="utf-8"))

        sample_cv = cross_validate_instructions(phases, sp)
        full_cv = full_cross_validate_instructions(exe, sp, rizin_bin=rizin_bin, max_exec_bytes=0)
        cfg_cv = cross_validate_cfg(exe, sp, inv_funcs, rizin_bin=rizin_bin, rizin_sample_functions=20, rizin_functions=rz_inv_funcs)
        fn_cv = cross_validate_functions(phases, sp)

        sample_insn_results[name] = sample_cv
        full_insn_results[name] = full_cv
        cfg_results[name] = cfg_cv
        fn_range_results[name] = fn_cv

        for d in full_cv.get("confirmed_mismatches", []):
            disagreements_all.append({"fixture": name, "scope": "instruction", **d})
        for d in full_cv.get("representation_differences", [])[:15]:
            disagreements_all.append({"fixture": name, "scope": "instruction_representation_sample", **d})
        for d in full_cv.get("ambiguous_results", [])[:15]:
            disagreements_all.append({"fixture": name, "scope": "instruction_ambiguous_sample", **d})
        for d in full_cv.get("unresolved_results", [])[:15]:
            disagreements_all.append({"fixture": name, "scope": "instruction_unresolved_sample", **d})
        for d in cfg_cv.get("rizin_cfg_sample", {}).get("unmatched_edges", []):
            disagreements_all.append({"fixture": name, "scope": "cfg_edge", "classification": "CFG_EDGE_DISAGREEMENT", **d})
        for d in fn_cv.get("disagreements", []):
            disagreements_all.append({"fixture": name, "scope": "function_boundary", **d})

        coverage_summary.append({
            "fixture": name,
            "sample_profile_instructions_checked": sample_cv.get("instructions_checked", 0),
            "full_profile": {
                "status": full_cv.get("status"),
                "engines": full_cv.get("independent_engines"),
                "total_executable_bytes": full_cv.get("total_executable_bytes"),
                "scanned_executable_bytes": full_cv.get("scanned_executable_bytes"),
                "truncated": full_cv.get("truncated", False),
                "byte_coverage_ratio": round(
                    full_cv.get("scanned_executable_bytes", 0) / max(1, full_cv.get("total_executable_bytes", 1)), 4
                ),
                "total_discovered_instructions": full_cv.get("total_discovered_instructions"),
                "total_comparable_instructions": full_cv.get("total_comparable_instructions"),
                "total_compared_instructions": full_cv.get("total_compared_instructions"),
                "matched_instructions": full_cv.get("matched_instructions"),
                "confirmed_mismatches_count": full_cv.get("confirmed_mismatches_count"),
                "representation_differences_count": full_cv.get("representation_differences_count"),
                "ambiguous_results_count": full_cv.get("ambiguous_results_count"),
                "unresolved_results_count": full_cv.get("unresolved_results_count"),
            },
            "cfg_validation": {
                "status": cfg_cv.get("status"),
                "capstone_functions_analyzed": cfg_cv.get("capstone_cfg", {}).get("functions_analyzed"),
                "edge_counts": cfg_cv.get("capstone_cfg", {}).get("edge_counts"),
                "rizin_cfg_sample": cfg_cv.get("rizin_cfg_sample"),
            },
            "function_crosscheck": {
                "ghidra_functions": fn_cv.get("ghidra_function_count"),
                "rizin_functions": fn_cv.get("rizin_function_count"),
                "exact_entry_matches": fn_cv.get("exact_entry_match_count"),
                "range_overlaps": fn_cv.get("range_overlap_count"),
            },
        })
        print(
            f"  {name}: full_insns={full_cv.get('matched_instructions')}/{full_cv.get('total_compared_instructions')} "
            f"mismatches={full_cv.get('confirmed_mismatches_count')} ambig={full_cv.get('ambiguous_results_count')} "
            f"unres={full_cv.get('unresolved_results_count')} cfg={cfg_cv.get('status')}",
            flush=True,
        )

    (OUT_DIR / "FULL_INSTRUCTION_CROSSCHECK.json").write_text(
        json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "sample_profile": sample_insn_results, "full_profile": full_insn_results}, indent=2),
        encoding="utf-8",
    )
    (OUT_DIR / "CFG_CROSSCHECK.json").write_text(
        json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "fixtures": cfg_results}, indent=2),
        encoding="utf-8",
    )
    (OUT_DIR / "FUNCTION_RANGE_CROSSCHECK.json").write_text(
        json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "fixtures": fn_range_results}, indent=2),
        encoding="utf-8",
    )
    (OUT_DIR / "DISAGREEMENT_CLASSIFICATION.json").write_text(
        json.dumps({
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "taxonomy": ["CONFIRMED_MISMATCH", "REPRESENTATION_DIFFERENCE", "CODE_DATA_AMBIGUITY", "ANALYSIS_SCOPE_DIFFERENCE", "CFG_EDGE_DISAGREEMENT", "AMBIGUOUS", "UNRESOLVED"],
            "totals_by_category": {
                "confirmed_instruction_mismatches": sum(c["full_profile"]["confirmed_mismatches_count"] for c in coverage_summary),
                "representation_differences": sum(c["full_profile"]["representation_differences_count"] for c in coverage_summary),
                "ambiguous_or_code_data": sum(c["full_profile"]["ambiguous_results_count"] for c in coverage_summary),
                "unresolved_instructions": sum(c["full_profile"]["unresolved_results_count"] for c in coverage_summary),
                "cfg_unmatched_edges": sum(len(cfg_results[c["fixture"]]["rizin_cfg_sample"]["unmatched_edges"]) for c in coverage_summary),
                "function_boundary_overlaps": sum(c["function_crosscheck"]["range_overlaps"] for c in coverage_summary),
            },
            "sampled_and_exact_items_recorded": len(disagreements_all),
            "items": disagreements_all,
        }, indent=2),
        encoding="utf-8",
    )
    (OUT_DIR / "CROSS_VALIDATION_COVERAGE.json").write_text(
        json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "fixtures": coverage_summary}, indent=2),
        encoding="utf-8",
    )
    print("=== FQ.06 COMPLETE ===", flush=True)


if __name__ == "__main__":
    main()
