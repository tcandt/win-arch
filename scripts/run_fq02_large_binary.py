"""FQ.02 — Real Large-Binary Full Decompilation (1024, 5000, 10000) & Controlled Interruption Checkpoint/Resume."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import psutil

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "artifacts" / "v3.1" / "final-quality-gate"
OUT_DIR.mkdir(parents=True, exist_ok=True)
BENCH_BIN = ROOT / "benchmarks" / "bin"

sys.path.insert(0, str(ROOT / "src"))

from winarch_mcp.adapters.ghidra import _headless_export_c
from winarch_mcp.adapters.rizin import rizin_analyze
from winarch_mcp.address_space import BinaryAddressSpace
from winarch_mcp.config import load_config
from winarch_mcp.workspace import WorkspaceManager, file_sha256


def measure_process_tree(fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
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
                smi = me.memory_info()
                s_rss = smi.rss
                s_priv = getattr(smi, "private", s_rss)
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
            stop.wait(0.2)

    cpu_before = me.cpu_times()
    t0 = time.perf_counter()
    sampler = threading.Thread(target=_sampler, daemon=True)
    sampler.start()
    try:
        res = fn()
    finally:
        stop.set()
        sampler.join(timeout=2.0)
    wall = round(time.perf_counter() - t0, 3)
    cpu_after = me.cpu_times()
    self_cpu = round((cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system), 3)
    return res, {
        "wall_clock_seconds": wall,
        "python_self_cpu_seconds": self_cpu,
        "peak_python_rss_mb": round(peak_self_rss / (1024 * 1024), 2),
        "peak_children_rss_mb": round(peak_child_rss / (1024 * 1024), 2),
        "peak_process_tree_rss_mb": round(peak_tree_rss / (1024 * 1024), 2),
        "peak_process_tree_private_mb": round(peak_tree_private / (1024 * 1024), 2),
        "observed_child_processes": sorted(observed_children),
    }


def parse_map_functions(map_path: Path, image_base: int, obj_prefix: str) -> dict[str, Any]:
    text = map_path.read_text(encoding="utf-8", errors="replace")
    func_re = re.compile(r"^\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+f\s+(i\s+)?(\S+)", re.M)
    all_rvas: dict[int, list[str]] = {}
    user_rvas: dict[int, list[str]] = {}
    for m in func_re.finditer(text):
        sym, va_hex, _is_i, obj = m.group(1), m.group(2), m.group(3), m.group(4)
        va = int(va_hex, 16)
        rva = va - image_base if va >= image_base else va
        all_rvas.setdefault(rva, []).append(sym)
        if obj.lower().startswith(obj_prefix.lower()):
            user_rvas.setdefault(rva, []).append(sym)
    return {
        "total_map_unique_rvas": len(all_rvas),
        "user_obj_unique_rvas": len(user_rvas),
        "user_rvas_set": set(user_rvas.keys()),
        "all_rvas_set": set(all_rvas.keys()),
    }


def verify_pseudocode_outputs(gh_res: dict[str, Any]) -> dict[str, Any]:
    """Independently inspect output inventory, status matrix, and actual .c files on disk."""
    inv_path = Path(gh_res["full_inventory_path"])
    sm_path = Path(gh_res["function_status_matrix_path"])
    src_dir = Path(gh_res["output_dir"])
    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    sm = json.loads(sm_path.read_text(encoding="utf-8"))
    inv_funcs = inv.get("functions", [])

    status_counts: dict[str, int] = {}
    verified_c_files = 0
    missing_c_files = 0
    empty_c_files = 0
    total_c_bytes = 0
    with_provenance = 0
    failed_records: list[dict[str, Any]] = []
    timeout_records: list[dict[str, Any]] = []
    external_records: list[dict[str, Any]] = []
    skipped_records: list[dict[str, Any]] = []
    not_attempted_records: list[dict[str, Any]] = []

    for f in inv_funcs:
        st = str(f.get("decompile_status", "UNKNOWN"))
        status_counts[st] = status_counts.get(st, 0) + 1
        if f.get("address_provenance"):
            with_provenance += 1
        if st in {"DECOMPILED", "THUNK"}:
            rel = f.get("file")
            cf = (src_dir / rel) if rel else None
            if cf and cf.is_file():
                sz = cf.stat().st_size
                if sz > 0:
                    verified_c_files += 1
                    total_c_bytes += sz
                else:
                    empty_c_files += 1
            else:
                missing_c_files += 1
        elif st == "FAILED":
            failed_records.append({"address": f.get("address"), "rva": f.get("rva"), "name": f.get("name"), "reason": f.get("status_reason")})
        elif st == "TIMEOUT":
            timeout_records.append({"address": f.get("address"), "rva": f.get("rva"), "name": f.get("name"), "reason": f.get("status_reason")})
        elif st == "EXTERNAL":
            external_records.append({"address": f.get("address"), "name": f.get("name")})
        elif st == "SKIPPED_BY_POLICY":
            skipped_records.append({"address": f.get("address"), "name": f.get("name"), "reason": f.get("status_reason")})
        elif st == "NOT_ATTEMPTED":
            not_attempted_records.append({"address": f.get("address"), "name": f.get("name"), "reason": f.get("status_reason")})

    return {
        "inventory_total_discovered": inv.get("total_discovered"),
        "inventory_rows": len(inv_funcs),
        "status_matrix_rows": len(sm),
        "truncated": inv.get("truncated"),
        "status_counts": status_counts,
        "verified_nonempty_c_files_on_disk": verified_c_files,
        "missing_c_files": missing_c_files,
        "empty_c_files": empty_c_files,
        "total_pseudocode_bytes": total_c_bytes,
        "functions_with_address_provenance": with_provenance,
        "failed_records": failed_records,
        "timeout_records": timeout_records,
        "external_count": len(external_records),
        "external_sample": external_records[:20],
        "skipped_records": skipped_records,
        "not_attempted_count": len(not_attempted_records),
    }


def run_controlled_interruption_test(cfg: Any, ws: WorkspaceManager) -> dict[str, Any]:
    """Prove checkpoint/resume by interrupting a live Ghidra export mid-run and resuming to 100% completion."""
    target = BENCH_BIN / "many_functions_1024_msvc_x64.exe"
    interrupt_parent = cfg.workspace_dir / "fq02_interrupt_probe"
    if interrupt_parent.exists():
        shutil.rmtree(interrupt_parent, ignore_errors=True)
    interrupt_parent.mkdir(parents=True, exist_ok=True)

    # Launch _headless_export_c in a worker thread, watch DECOMPILATION_CHECKPOINT.jsonl, and kill child java/ghidra at >=120 functions!
    holder: dict[str, Any] = {}

    def _run_part1() -> None:
        holder["part1"] = _headless_export_c(
            str(target), cfg, max_functions=0, timeout_seconds=10, output_dir="fq02_interrupt_probe"
        )

    th = threading.Thread(target=_run_part1, daemon=True)
    t0 = time.perf_counter()
    th.start()

    cp_file: Path | None = None
    lines_at_kill = 0
    killed_pid: int | None = None
    me = psutil.Process(os.getpid())
    deadline = time.monotonic() + 180.0

    while th.is_alive() and time.monotonic() < deadline:
        found = list(interrupt_parent.rglob("DECOMPILATION_CHECKPOINT.jsonl"))
        if found:
            cp_file = found[0]
            try:
                cnt = sum(1 for ln in cp_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
            except OSError:
                cnt = 0
            if cnt >= 150:
                lines_at_kill = cnt
                # Controlled interruption of Ghidra child process tree
                for ch in me.children(recursive=True):
                    if "java" in ch.name().lower() or "cmd" in ch.name().lower():
                        try:
                            killed_pid = ch.pid
                            ch.kill()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                break
        time.sleep(0.25)

    th.join(timeout=30)
    interrupted_wall = round(time.perf_counter() - t0, 3)

    if cp_file is None or not cp_file.is_file():
        return {"status": "FAILED", "reason": "Checkpoint JSONL was never created before completion/timeout."}

    partial_run_dir = cp_file.parent
    cp_rows_before = [
        json.loads(ln) for ln in cp_file.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()
    ]
    c_files_before = list((partial_run_dir / "source").rglob("*.c"))

    # Now resume from partial_run_dir!
    t1 = time.perf_counter()
    resumed = _headless_export_c(
        str(target), cfg, max_functions=0, timeout_seconds=10,
        output_dir="fq02_resumed_probe", resume_dir=str(partial_run_dir),
    )
    resume_wall = round(time.perf_counter() - t1, 3)
    verified = verify_pseudocode_outputs(resumed) if resumed.get("ok") else {}
    cov = resumed.get("coverage", {})
    return {
        "status": "VERIFIED" if (
            resumed.get("ok")
            and cov.get("total_resumed_from_checkpoint", 0) >= 150
            and cov.get("decompilation_coverage_of_eligible") == 1.0
            and verified.get("missing_c_files") == 0
        ) else "FAILED",
        "target": str(target),
        "interruption_method": "controlled_child_process_kill_at_checkpoint_threshold",
        "killed_pid": killed_pid,
        "interrupted_after_seconds": interrupted_wall,
        "checkpoint_lines_at_kill": lines_at_kill,
        "checkpoint_records_persisted_on_disk": len(cp_rows_before),
        "c_files_persisted_before_resume": len(c_files_before),
        "partial_run_dir": str(partial_run_dir),
        "resumed_run_dir": resumed.get("run_dir"),
        "resumed_wall_seconds": resume_wall,
        "coverage_after_resume": cov,
        "independent_disk_verification": verified,
    }


def main() -> None:
    cfg = load_config()
    cfg.headless_timeout = 1800.0  # Allow plenty of time for 5k/10k uncapped runs
    ws = WorkspaceManager(cfg)

    fixtures = [
        ("many_functions_1024_msvc_x64", BENCH_BIN / "many_functions_1024_msvc_x64.exe", BENCH_BIN / "many_functions_1024_msvc_x64.map", "many_1024"),
        ("many_functions_5000_msvc_x64", BENCH_BIN / "many_functions_5000_msvc_x64.exe", BENCH_BIN / "many_functions_5000_msvc_x64.map", "many_5000"),
        ("many_functions_10000_msvc_x64", BENCH_BIN / "many_functions_10000_msvc_x64.exe", BENCH_BIN / "many_functions_10000_msvc_x64.map", "many_10000"),
    ]

    manifests: list[dict[str, Any]] = []
    coverage_rows: list[dict[str, Any]] = []
    perf_rows: list[dict[str, Any]] = []
    inv_1024_saved = False

    for name, exe, map_file, obj_prefix in fixtures:
        print(f"=== [FQ.02] Full UNCAPPED decompilation on {name} ===", flush=True)
        space = BinaryAddressSpace.from_file(exe)
        gt = parse_map_functions(map_file, space.image_base, obj_prefix)

        gh_res, perf = measure_process_tree(lambda p=exe, n=name: _headless_export_c(
            str(p), cfg, max_functions=0, timeout_seconds=10, output_dir=f"fq02_{n}"
        ))
        rz_res = rizin_analyze(exe, cfg, ws, operation="functions", limit=0)

        verified = verify_pseudocode_outputs(gh_res) if gh_res.get("ok") else {}
        cov = gh_res.get("coverage", {})
        inv_path = Path(gh_res["full_inventory_path"]) if gh_res.get("full_inventory_path") else None
        inv_funcs = json.loads(inv_path.read_text(encoding="utf-8")).get("functions", []) if (inv_path and inv_path.is_file()) else []
        gh_non_ext_rvas = {int(f["rva"], 16) for f in inv_funcs if not f.get("is_external") and f.get("rva")}

        if name == "many_functions_1024_msvc_x64" and inv_path and inv_path.is_file():
            shutil.copy2(inv_path, OUT_DIR / "LARGE_BINARY_FULL_INVENTORY.json")
            inv_1024_saved = True

        user_matched = len(gh_non_ext_rvas & gt["user_rvas_set"])
        all_matched = len(gh_non_ext_rvas & gt["all_rvas_set"])
        attempted = cov.get("total_attempted", 0)
        failed_cnt = cov.get("total_failed", 0)

        manifests.append({
            "fixture": name,
            "executable": str(exe),
            "sha256": file_sha256(exe),
            "size_bytes": exe.stat().st_size,
            "pdb_exists": exe.with_suffix(".pdb").is_file(),
            "map_exists": map_file.is_file(),
            "ghidra_ok": bool(gh_res.get("ok")),
            "ghidra_run_dir": gh_res.get("run_dir"),
            "full_inventory_path": gh_res.get("full_inventory_path"),
            "status_matrix_path": gh_res.get("function_status_matrix_path"),
            "failures_path": gh_res.get("decompilation_failures_path"),
            "pseudocode_dir": gh_res.get("output_dir"),
            "checkpoint_path": gh_res.get("checkpoint_path"),
            "rizin_discovered": rz_res.get("raw_total", 0),
        })

        coverage_rows.append({
            "fixture": name,
            "ground_truth_map_user_unique_rvas": gt["user_obj_unique_rvas"],
            "ground_truth_map_all_unique_rvas": gt["total_map_unique_rvas"],
            "rizin_discovered": rz_res.get("raw_total", 0),
            "ghidra_coverage": cov,
            "ghidra_user_map_matched": user_matched,
            "ghidra_user_map_recall": round(user_matched / gt["user_obj_unique_rvas"], 4) if gt["user_obj_unique_rvas"] else 0.0,
            "ghidra_all_map_matched": all_matched,
            "independent_disk_verification": verified,
        })

        perf_rows.append({
            "fixture": name,
            "size_bytes": exe.stat().st_size,
            "mode": "full_uncapped_decompile",
            **perf,
            "total_pseudocode_bytes": verified.get("total_pseudocode_bytes", 0),
            "failure_rate": round(failed_cnt / attempted, 4) if attempted else 0.0,
        })
        print(
            f"  DONE {name}: disc={cov.get('total_discovered')} elig={cov.get('total_eligible')} "
            f"decomp={cov.get('total_decompiled')} verified_c={verified.get('verified_nonempty_c_files_on_disk')} "
            f"user_recall={user_matched}/{gt['user_obj_unique_rvas']} wall={perf['wall_clock_seconds']}s rss={perf['peak_process_tree_rss_mb']}MB",
            flush=True,
        )

    print("=== [FQ.02] Running controlled interruption checkpoint/resume test ===", flush=True)
    cp_report = run_controlled_interruption_test(cfg, ws)
    print("  Checkpoint/resume verdict:", cp_report.get("status"), flush=True)

    (OUT_DIR / "LARGE_BINARY_DECOMPILATION_MANIFEST.json").write_text(json.dumps(manifests, indent=2), encoding="utf-8")
    (OUT_DIR / "LARGE_BINARY_COVERAGE.json").write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "large_binary_1024_inventory_saved": inv_1024_saved,
        "fixtures": coverage_rows,
    }, indent=2), encoding="utf-8")
    (OUT_DIR / "LARGE_BINARY_PERFORMANCE.json").write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "measurement_method": "psutil recursive child process-tree RSS / PrivateBytes / wall-clock / disk pseudocode size",
        "records": perf_rows,
    }, indent=2), encoding="utf-8")
    (OUT_DIR / "CHECKPOINT_RESUME_REPORT.json").write_text(json.dumps(cp_report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
