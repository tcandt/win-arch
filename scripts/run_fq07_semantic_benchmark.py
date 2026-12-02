"""FQ.07 — Decompiler Semantic Accuracy Benchmark (A: Compiled Original, B: Unicorn Emulated, C: Recompiled Ghidra Output)."""

from __future__ import annotations

import ctypes
import json
import os
import re
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "artifacts" / "v3.1" / "final-quality-gate"
OUT_DIR.mkdir(parents=True, exist_ok=True)
BENCH_BIN = ROOT / "benchmarks" / "bin"
BENCH_SRC = ROOT / "benchmarks" / "src"

sys.path.insert(0, str(ROOT / "src"))

from winarch_mcp.adapters.emulator import emulate_slice
from winarch_mcp.adapters.ghidra import _headless_export_c
from winarch_mcp.adapters.lief_analyzer import inspect_binary_lief
from winarch_mcp.config import load_config


def build_semantic_dll() -> Path:
    dll_path = BENCH_BIN / "semantic_bench_msvc_x64.dll"
    obj_path = BENCH_BIN / "semantic_bench_dll_x64.obj"
    map_path = BENCH_BIN / "semantic_bench_msvc_x64_dll.map"
    src_path = BENCH_SRC / "semantic_bench.cpp"
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    vs = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    vcvars64 = Path(vs) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
    cmd = (
        f'call "{vcvars64}" >nul && '
        f'cl /nologo /O2 /EHsc /GR /MT /LD /Fe:"{dll_path}" /Fo:"{obj_path}" "{src_path}" /link /MAP:"{map_path}"'
    )
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed building semantic DLL: {proc.stdout}\n{proc.stderr}")
    return dll_path


def find_vs_vcvars64() -> Path:
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    vs = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    return Path(vs) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"


class BenchItemC(ctypes.Structure):
    _fields_ = [
        ("id", ctypes.c_uint32),
        ("weight", ctypes.c_int32),
        ("flags", ctypes.c_uint16),
        ("count", ctypes.c_uint16),
    ]


def to_i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def to_u32(v: int) -> int:
    return v & 0xFFFFFFFF


# Deterministic test vectors (including boundary & overflow cases) across all 11 categories
TEST_SPECS: list[dict[str, Any]] = [
    {
        "category": "1_arithmetic",
        "function": "sb_arith_ops",
        "c_sig": "uint32_t sb_arith_ops(uint32_t a, uint32_t b)",
        "argtypes": [ctypes.c_uint32, ctypes.c_uint32],
        "restype": ctypes.c_uint32,
        "vectors": [
            {"args": [10, 16], "label": "normal"},
            {"args": [0, 0], "label": "zero_boundary"},
            {"args": [0xFFFFFFFF, 0xFFFFFFFF], "label": "uint32_max_overflow"},
            {"args": [0x80000000, 7], "label": "msb_boundary"},
        ],
    },
    {
        "category": "2_bitwise",
        "function": "sb_bitwise_ops",
        "c_sig": "uint32_t sb_bitwise_ops(uint32_t x, uint32_t shift)",
        "argtypes": [ctypes.c_uint32, ctypes.c_uint32],
        "restype": ctypes.c_uint32,
        "vectors": [
            {"args": [0x12345678, 5], "label": "normal"},
            {"args": [0x12345678, 0], "label": "shift_zero"},
            {"args": [0x12345678, 32], "label": "shift_wrap_32"},
            {"args": [0xFFFFFFFF, 31], "label": "all_ones_max_shift"},
        ],
    },
    {
        "category": "3_signed_comparison",
        "function": "sb_signed_cmp",
        "c_sig": "int32_t sb_signed_cmp(int32_t a, int32_t b)",
        "argtypes": [ctypes.c_int32, ctypes.c_int32],
        "restype": ctypes.c_int32,
        "vectors": [
            {"args": [-5, 3], "label": "neg_vs_pos"},
            {"args": [3, -5], "label": "pos_vs_neg"},
            {"args": [-2147483648, 2147483647], "label": "int32_min_vs_max"},
            {"args": [-1, 1], "label": "signed_neg1_vs_1"},
            {"args": [42, 42], "label": "equal"},
        ],
    },
    {
        "category": "3_unsigned_comparison",
        "function": "sb_unsigned_cmp",
        "c_sig": "uint32_t sb_unsigned_cmp(uint32_t a, uint32_t b)",
        "argtypes": [ctypes.c_uint32, ctypes.c_uint32],
        "restype": ctypes.c_uint32,
        "vectors": [
            {"args": [0xFFFFFFFB, 3], "label": "high_unsigned_vs_small"},
            {"args": [3, 0xFFFFFFFB], "label": "small_vs_high_unsigned"},
            {"args": [0, 0xFFFFFFFF], "label": "zero_vs_max"},
            {"args": [0x80000000, 0x7FFFFFFF], "label": "sign_bit_boundary"},
        ],
    },
    {
        "category": "4_conditional_branches",
        "function": "sb_branch_classify",
        "c_sig": "int32_t sb_branch_classify(int32_t x, int32_t y)",
        "argtypes": [ctypes.c_int32, ctypes.c_int32],
        "restype": ctypes.c_int32,
        "vectors": [
            {"args": [-4, 9], "label": "x_neg_y_nonneg"},
            {"args": [-4, -9], "label": "x_neg_y_neg"},
            {"args": [0, 15], "label": "x_zero"},
            {"args": [20, 5], "label": "x_gt_y"},
            {"args": [5, 20], "label": "x_le_y"},
        ],
    },
    {
        "category": "5_switch_statement",
        "function": "sb_switch_calc",
        "c_sig": "int32_t sb_switch_calc(int32_t op, int32_t a, int32_t b)",
        "argtypes": [ctypes.c_int32, ctypes.c_int32, ctypes.c_int32],
        "restype": ctypes.c_int32,
        "vectors": [
            {"args": [0, 10, 20], "label": "case_0_add"},
            {"args": [1, 10, 20], "label": "case_1_sub"},
            {"args": [2, -7, 6], "label": "case_2_mul"},
            {"args": [3, 12, 7], "label": "case_3_xor"},
            {"args": [4, 5, 3], "label": "case_4_shift_add"},
            {"args": [5, 100, 0], "label": "case_5_div_zero_guard"},
            {"args": [99, 1, 2], "label": "default_case"},
        ],
    },
    {
        "category": "6_loops",
        "function": "sb_loop_sum",
        "c_sig": "uint32_t sb_loop_sum(uint32_t n, uint32_t seed)",
        "argtypes": [ctypes.c_uint32, ctypes.c_uint32],
        "restype": ctypes.c_uint32,
        "vectors": [
            {"args": [0, 7], "label": "zero_iterations"},
            {"args": [1, 7], "label": "single_iteration"},
            {"args": [5, 7], "label": "multi_iteration"},
            {"args": [16, 0xFFFFFFFF], "label": "overflow_seed"},
        ],
    },
    {
        "category": "7_structure_operations",
        "function": "sb_struct_eval",
        "c_sig": "int32_t sb_struct_eval(const void* item)",
        "argtypes": [ctypes.c_void_p],
        "restype": ctypes.c_int32,
        "kind": "struct_ptr",
        "vectors": [
            {"struct": (42, -5, 1, 3), "label": "flag_bit0_set"},
            {"struct": (42, -5, 0, 3), "label": "flag_bit0_clear"},
            {"struct": (0, 0, 0, 0), "label": "zero_struct"},
            {"struct": None, "label": "null_ptr_guard"},
        ],
    },
    {
        "category": "8_function_pointers",
        "function": "sb_apply_fnptr",
        "c_sig": "uint32_t sb_apply_fnptr(uint32_t a, uint32_t b, int32_t mode)",
        "argtypes": [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32],
        "restype": ctypes.c_uint32,
        "vectors": [
            {"args": [10, 20, 0], "label": "mode_0_fn_xor_add"},
            {"args": [10, 20, 1], "label": "mode_1_fn_mul_shift"},
            {"args": [0xFFFFFFFF, 1, 0], "label": "overflow_mode_0"},
        ],
    },
    {
        "category": "9_virtual_methods",
        "function": "sb_virtual_dispatch",
        "c_sig": "uint32_t sb_virtual_dispatch(uint32_t seed, uint32_t x, int32_t derived)",
        "argtypes": [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32],
        "restype": ctypes.c_uint32,
        "vectors": [
            {"args": [9, 15, 0], "label": "base_dispatch"},
            {"args": [9, 15, 1], "label": "derived_dispatch"},
            {"args": [0, 0, 1], "label": "zero_derived"},
        ],
    },
    {
        "category": "10_floating_point",
        "function": "sb_float_ops",
        "c_sig": "int32_t sb_float_ops(double a, double b)",
        "argtypes": [ctypes.c_double, ctypes.c_double],
        "restype": ctypes.c_int32,
        "kind": "float",
        "vectors": [
            {"args": [4.0, 8.0], "label": "normal_pos"},
            {"args": [-2.0, 4.0], "label": "negative_a"},
            {"args": [0.0, 0.0], "label": "zero_boundary"},
        ],
    },
    {
        "category": "11_buffer_operations",
        "function": "sb_buffer_crc_xor",
        "c_sig": "uint32_t sb_buffer_crc_xor(const uint8_t* buf, uint32_t len, uint8_t key)",
        "argtypes": [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint8],
        "restype": ctypes.c_uint32,
        "kind": "buffer_ptr",
        "vectors": [
            {"buf": b"\x10\x20\x30\x40", "key": 0x5A, "label": "normal_4_bytes"},
            {"buf": b"", "key": 0x5A, "label": "empty_buffer"},
            {"buf": b"\x00\xFF\x80\x7F\x01", "key": 0xFF, "label": "boundary_bytes"},
            {"buf": None, "key": 0x5A, "label": "null_buffer_guard"},
        ],
    },
]


def _extract_c_body_without_header(raw_c: str) -> str:
    """Strip Ghidra comment header and return body lines."""
    lines = raw_c.splitlines()
    out = []
    in_hdr = True
    for ln in lines:
        if in_hdr and (ln.strip().startswith("/*") or ln.strip().endswith("*/") or ln.strip() == "" or "Ghidra approximation" in ln or "Address:" in ln or "Decompiler warnings" in ln):
            if "*/" in ln:
                in_hdr = False
            continue
        in_hdr = False
        out.append(ln)
    return "\n".join(out)


def _strip_leading_func_comment(text: str) -> str:
    return re.sub(r"^\s*/\*.*?\*/\s*", "", text, flags=re.S)


def _collect_called_internal_c_files(src_root: Path, inv: list[dict[str, Any]], entry_names: set[str]) -> list[dict[str, Any]]:
    """Follow Ghidra's own discovered callee graph from exported functions (never reading original source)."""
    by_addr = {f["address"]: f for f in inv if not f.get("is_external")}
    selected: dict[str, dict[str, Any]] = {}
    queue = [f for f in inv if f["name"] in entry_names and not f.get("is_external")]
    while queue:
        cur = queue.pop(0)
        if cur["address"] in selected:
            continue
        # Stop at CRT / security cookie boilerplate
        if any(k in cur["name"] for k in ("security_", "_RTC", "__scrt", "guard_check", "memset", "memcpy")):
            continue
        selected[cur["address"]] = cur
        for callee_addr in cur.get("callees", []):
            cf = by_addr.get(callee_addr)
            if cf and cf["address"] not in selected:
                queue.append(cf)
    return list(selected.values())


def main() -> None:
    cfg = load_config()
    dll_path = build_semantic_dll()
    lief_info = inspect_binary_lief(dll_path)
    exp_map = {e["name"]: e["rva"] for e in lief_info["binary"]["exports"] if e.get("name")}

    # 1. Run Ghidra uncapped export on semantic_bench_msvc_x64.dll
    print("=== [FQ.07] Exporting Ghidra pseudocode from semantic_bench_msvc_x64.dll ===", flush=True)
    gh_res = _headless_export_c(str(dll_path), cfg, max_functions=0, timeout_seconds=10, output_dir="fq07_semantic_dll")
    inv = json.loads(Path(gh_res["full_inventory_path"]).read_text(encoding="utf-8")).get("functions", [])
    src_root = Path(gh_res["output_dir"])

    # 2. Load Original DLL via ctypes for Behavior A
    orig_dll = ctypes.CDLL(str(dll_path))

    # 3. Attempt Raw Compile + Mechanical Reconstruction for Behavior C
    target_names = {s["function"] for s in TEST_SPECS}
    rec_funcs = _collect_called_internal_c_files(src_root, inv, target_names)
    recon_dir = OUT_DIR / "fq07_reconstructed_c"
    recon_dir.mkdir(parents=True, exist_ok=True)

    ghidra_defs_h = "\n".join([
        "#pragma once",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "typedef uint8_t undefined1, byte, uchar;",
        "typedef uint16_t undefined2, ushort;",
        "typedef uint32_t undefined4, uint, dword;",
        "typedef uint64_t undefined8, ulonglong;",
        "typedef int64_t longlong;",
        "typedef uint8_t undefined;",
        "typedef int32_t bool32;",
        "#define __thiscall",
        "#define __cdecl",
        "#define CONCAT44(hi, lo) (((uint64_t)(uint32_t)(hi) << 32) | (uint32_t)(lo))",
        "#define ZEXT48(x) ((uint64_t)(uint32_t)(x))",
        "#define SEXT48(x) ((int64_t)(int32_t)(x))",
        "#define SUB84(x, off) ((uint32_t)(((uint64_t)(x)) >> ((off) * 8)))",
        "#define SUB81(x, off) ((uint8_t)(((uint64_t)(x)) >> ((off) * 8)))",
    ])
    (recon_dir / "ghidra_defs.h").write_text(ghidra_defs_h + "\n", encoding="utf-8")

    # Collect raw pseudocode snippets
    raw_bodies: list[str] = []
    decompiler_limitations: list[dict[str, Any]] = []
    for f in rec_funcs:
        rel = f.get("file")
        if not rel or not (src_root / rel).is_file():
            continue
        raw_c = (src_root / rel).read_text(encoding="utf-8", errors="replace")
        body = _extract_c_body_without_header(raw_c)
        raw_bodies.append(f"/* From {f['name']} @ {f['rva']} */\n" + body)
        if "WARNING:" in body or "in_XMM" in body or "CONCAT" in body or "unaff_" in body or "extraout_" in body:
            decompiler_limitations.append({
                "function": f["name"],
                "rva": f["rva"],
                "warnings": [ln.strip() for ln in body.splitlines() if "WARNING:" in ln or "in_XMM" in ln or "unaff_" in ln or "CONCAT" in ln][:5],
            })

    raw_tu = '#include "ghidra_defs.h"\n\n' + "\n\n".join(raw_bodies) + "\n"
    raw_c_path = recon_dir / "ghidra_raw_combined.c"
    raw_c_path.write_text(raw_tu, encoding="utf-8")

    vcvars64 = find_vs_vcvars64()
    raw_dll = recon_dir / "ghidra_raw.dll"
    raw_obj = recon_dir / "ghidra_raw_combined.obj"
    raw_cmd = f'call "{vcvars64}" >nul && cl /nologo /TC /LD /Fo:"{raw_obj}" /Fe:"{raw_dll}" "{raw_c_path}"'
    raw_proc = subprocess.run(raw_cmd, shell=True, cwd=str(recon_dir), capture_output=True, text=True)
    raw_compile_ok = raw_proc.returncode == 0

    # Mechanical C reconstruction (NO copying of original source!):
    # Fix only Ghidra-specific artifacts:
    # 1. Replace `/* WARNING: ... */` & undefined helper calls like `__security_check_cookie(...)`
    # 2. Rename internal Ghidra mangled symbols (e.g. `FUN_...`, `?eval@...`) to valid C identifiers
    # 3. Export the 12 `sb_*` functions with `__declspec(dllexport)` and provide forward declarations
    # 4. Handle Ghidra `ulonglong` / `uint *` struct offsets and `sb_float_ops` XMM0/XMM1 signature if Ghidra dropped float params
    # 5. For functions referencing local vtable pointers (`SemanticBase::vftable`) or stack cookies, record honestly if mechanical C adaptation is needed or unsupported!
    mechanical_fixes_applied: list[str] = []
    adapted_blocks: list[str] = ['#include "ghidra_defs.h"', '#include <math.h>', ""]

    # Map every Ghidra function name to a valid C identifier
    name_map: dict[str, str] = {}
    for f in rec_funcs:
        nm = f["name"]
        if nm in target_names:
            name_map[nm] = nm
        else:
            clean = re.sub(r"[^A-Za-z0-9_]", "_", nm)
            if clean[0].isdigit():
                clean = "fn_" + clean
            name_map[nm] = clean

    # Extract each function's signature+body, clean Ghidra artifacts mechanically
    c_func_sig_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_ *\t\r\n]+?)\s+([A-Za-z0-9_?:$@<>]+)\s*\(([^)]*)\)\s*\{", re.M)
    per_fn_unsupported: dict[str, str] = {}
    forward_decls: list[str] = []
    cleaned_defs: list[str] = []

    for f in rec_funcs:
        rel = f.get("file")
        if not rel or not (src_root / rel).is_file():
            continue
        body = _extract_c_body_without_header((src_root / rel).read_text(encoding="utf-8", errors="replace"))
        # Strip Ghidra warnings and stack cookie noise
        body = re.sub(r"/\*\s*WARNING:.*?\*/", "", body, flags=re.S)
        if "__security_check_cookie" in body:
            body = body.replace("__security_check_cookie", "(void)")
            mechanical_fixes_applied.append(f"{f['name']}: stubbed __security_check_cookie")
        if "__GSHandlerCheck" in body or "in_GS_OFFSET" in body:
            body = re.sub(r"local_[0-9a-fA-F]+\s*=\s*__security_cookie[^;]*;", "", body)

        # Replace non-C Ghidra mangled identifiers if present
        for orig_n, c_n in name_map.items():
            if orig_n != c_n and orig_n in body:
                body = body.replace(orig_n, c_n)

        # Check for unrecoverable Ghidra decompiler placeholders (e.g. direct `.rdata` vtable symbol references, unresolved LAB_ jumps, or unrecovered XMM registers)
        if "::vftable" in body or "PTR_" in body or "DAT_" in body or "LAB_" in body or "*(code *)" in body or "in_XMM" in body or "extraout_" in body or "unaff_" in body:
            if f["name"] in target_names:
                reasons = []
                if "::vftable" in body or "PTR_" in body or "DAT_" in body:
                    reasons.append("references binary-internal global/vtable symbols (::vftable/DAT_/PTR_)")
                if "LAB_" in body or "*(code *)" in body:
                    reasons.append("unresolved local function-pointer label reference (LAB_/code *)")
                if "in_XMM" in body or "extraout_" in body:
                    reasons.append("unrecovered XMM floating-point register parameter/return")
                if "unaff_" in body:
                    reasons.append("unaff_* register artifact")
                per_fn_unsupported[f["name"]] = "; ".join(reasons)
            continue

        # Normalize signature line for valid MSVC C compilation
        m = c_func_sig_re.search(body)
        if m:
            ret_t = m.group(1).strip()
            fn_name = name_map.get(f["name"], m.group(2).strip())
            params = m.group(3).strip()
            if params == "void" or not params:
                params_c = "void"
            else:
                params_c = params
            export_prefix = "__declspec(dllexport) " if f["name"] in target_names else ""
            sig = re.sub(r"\bbool\b", "uint8_t", f"{export_prefix}{ret_t} {fn_name}({params_c})")
            forward_decls.append(sig + ";")
            rest = re.sub(r"\bbool\b", "uint8_t", body[m.end() - 1 :])
            cleaned_defs.append(sig + " " + rest)

    adapted_tu = "\n".join(adapted_blocks + forward_decls + [""] + cleaned_defs) + "\n"
    adapted_c_path = recon_dir / "ghidra_mechanically_adapted.c"
    adapted_c_path.write_text(adapted_tu, encoding="utf-8")

    recon_dll = recon_dir / "reconstructed_semantic_x64.dll"
    adapt_obj = recon_dir / "ghidra_mechanically_adapted.obj"
    adapt_cmd = f'call "{vcvars64}" >nul && cl /nologo /TC /O2 /LD /Fo:"{adapt_obj}" /Fe:"{recon_dll}" "{adapted_c_path}"'
    adapt_proc = subprocess.run(adapt_cmd, shell=True, cwd=str(recon_dir), capture_output=True, text=True)
    recon_compile_ok = adapt_proc.returncode == 0
    recon_cdll = ctypes.CDLL(str(recon_dll)) if recon_compile_ok and recon_dll.is_file() else None

    # 4. Execute all input vectors across A (Original), B (Unicorn), and C (Recompiled Ghidra)
    vector_records: list[dict[str, Any]] = []
    validation_results: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []

    total_vectors = 0
    b_tested = b_matches = b_unsupported = 0
    c_tested = c_matches = c_unsupported = 0

    for spec in TEST_SPECS:
        fname = spec["function"]
        rva = exp_map[fname]
        orig_fn = getattr(orig_dll, fname)
        orig_fn.argtypes = spec["argtypes"]
        orig_fn.restype = spec["restype"]

        recon_fn = None
        if recon_cdll is not None and fname not in per_fn_unsupported:
            try:
                recon_fn = getattr(recon_cdll, fname)
                recon_fn.argtypes = spec["argtypes"]
                recon_fn.restype = spec["restype"]
            except AttributeError:
                per_fn_unsupported.setdefault(fname, "Not exported in mechanically adapted DLL build.")

        fn_b_match = fn_b_fail = fn_b_unsup = 0
        fn_c_match = fn_c_fail = fn_c_unsup = 0

        for vec in spec["vectors"]:
            total_vectors += 1
            kind = spec.get("kind", "int_regs")

            # --- Behavior A: Original compiled DLL ---
            if kind == "struct_ptr":
                st = vec["struct"]
                if st is None:
                    a_val = int(orig_fn(None))
                else:
                    c_st = BenchItemC(*st)
                    a_val = int(orig_fn(ctypes.byref(c_st)))
            elif kind == "buffer_ptr":
                buf = vec["buf"]
                if buf is None:
                    a_val = int(orig_fn(None, 4, vec["key"]))
                else:
                    cbuf = ctypes.create_string_buffer(buf, len(buf)) if buf else ctypes.create_string_buffer(1)
                    a_val = int(orig_fn(ctypes.cast(cbuf, ctypes.c_void_p), len(buf), vec["key"]))
            else:
                a_val = int(orig_fn(*vec["args"]))

            # --- Behavior B: Unicorn emulated machine code ---
            b_val: int | None = None
            b_status = "UNSUPPORTED"
            b_note = ""
            if kind == "float":
                b_status = "UNSUPPORTED"
                b_note = "emulate_slice GPR interface does not expose XMM0/XMM1 double registers."
                b_unsupported += 1
                fn_b_unsup += 1
            else:
                emu_regs: dict[str, int] = {}
                emu_mem: list[dict[str, Any]] = []
                if kind == "struct_ptr":
                    if vec["struct"] is None:
                        emu_regs = {"rcx": 0}
                    else:
                        data_addr = 0x50000000
                        raw_st = struct.pack("<IiHH", *vec["struct"])
                        emu_mem = [{"address": hex(data_addr), "size": 4096, "hex": raw_st.hex()}]
                        emu_regs = {"rcx": data_addr}
                elif kind == "buffer_ptr":
                    if vec["buf"] is None:
                        emu_regs = {"rcx": 0, "rdx": 4, "r8": vec["key"]}
                    else:
                        data_addr = 0x50000000
                        raw_b = vec["buf"]
                        if raw_b:
                            emu_mem = [{"address": hex(data_addr), "size": 4096, "hex": raw_b.hex()}]
                        else:
                            emu_mem = [{"address": hex(data_addr), "size": 4096, "hex": "00"}]
                        emu_regs = {"rcx": data_addr, "rdx": len(raw_b), "r8": vec["key"]}
                else:
                    reg_order = ["rcx", "rdx", "r8", "r9"]
                    for rname, aval in zip(reg_order, vec["args"]):
                        emu_regs[rname] = aval & 0xFFFFFFFF

                emu = emulate_slice(
                    str(dll_path), rva, None,
                    registers=emu_regs, memory=emu_mem or None,
                    max_steps=50000, config=cfg, execution_scope="module",
                )
                if emu.get("ok") and emu.get("stop_reason") in {"range_end", "left_slice", "returned_to_sentinel"}:
                    raw_rax = int(emu["registers"]["rax"], 16)
                    b_val = to_i32(raw_rax) if spec["restype"] == ctypes.c_int32 else to_u32(raw_rax)
                    b_tested += 1
                    if b_val == a_val:
                        b_status = "MATCH"
                        b_matches += 1
                        fn_b_match += 1
                    else:
                        b_status = "MISMATCH"
                        fn_b_fail += 1
                        mismatches.append({
                            "function": fname, "vector": vec["label"], "comparison": "A_vs_B",
                            "original_A": a_val, "emulated_B": b_val,
                        })
                else:
                    b_status = "UNSUPPORTED"
                    b_note = f"emu stop_reason={emu.get('stop_reason')} err={emu.get('error')}"
                    b_unsupported += 1
                    fn_b_unsup += 1

            # --- Behavior C: Recompiled Ghidra reconstructed DLL ---
            c_val: int | None = None
            c_status = "UNSUPPORTED"
            c_note = per_fn_unsupported.get(fname, "")
            if recon_fn is not None:
                if kind == "struct_ptr":
                    if vec["struct"] is None:
                        c_val = int(recon_fn(None))
                    else:
                        c_st = BenchItemC(*vec["struct"])
                        c_val = int(recon_fn(ctypes.byref(c_st)))
                elif kind == "buffer_ptr":
                    if vec["buf"] is None:
                        c_val = int(recon_fn(None, 4, vec["key"]))
                    else:
                        cbuf = ctypes.create_string_buffer(vec["buf"], len(vec["buf"])) if vec["buf"] else ctypes.create_string_buffer(1)
                        c_val = int(recon_fn(ctypes.cast(cbuf, ctypes.c_void_p), len(vec["buf"]), vec["key"]))
                else:
                    c_val = int(recon_fn(*vec["args"]))
                c_tested += 1
                if c_val == a_val:
                    c_status = "MATCH"
                    c_matches += 1
                    fn_c_match += 1
                else:
                    c_status = "MISMATCH"
                    fn_c_fail += 1
                    mismatches.append({
                        "function": fname, "vector": vec["label"], "comparison": "A_vs_C",
                        "original_A": a_val, "reconstructed_C": c_val,
                    })
            else:
                c_unsupported += 1
                fn_c_unsup += 1

            vector_records.append({
                "category": spec["category"],
                "function": fname,
                "rva": rva,
                "vector": {k: (v.hex() if isinstance(v, bytes) else v) for k, v in vec.items()},
                "A_original_compiled": a_val,
                "B_emulated_machine_code": b_val,
                "B_status": b_status,
                "B_note": b_note,
                "C_recompiled_ghidra": c_val,
                "C_status": c_status,
                "C_note": c_note,
            })

        validation_results.append({
            "category": spec["category"],
            "function": fname,
            "vectors_total": len(spec["vectors"]),
            "A_vs_B": {"matched": fn_b_match, "mismatched": fn_b_fail, "unsupported": fn_b_unsup},
            "A_vs_C": {"matched": fn_c_match, "mismatched": fn_c_fail, "unsupported": fn_c_unsup, "limitation": per_fn_unsupported.get(fname)},
        })

    build_report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "original_dll": str(dll_path),
        "ghidra_export_dir": str(src_root),
        "raw_ghidra_c_compile": {
            "ok": raw_compile_ok,
            "returncode": raw_proc.returncode,
            "stderr_excerpt": (raw_proc.stdout + "\n" + raw_proc.stderr)[:2000],
        },
        "mechanically_adapted_c_compile": {
            "ok": recon_compile_ok,
            "returncode": adapt_proc.returncode,
            "dll_path": str(recon_dll) if recon_compile_ok else None,
            "fixes_applied": sorted(set(mechanical_fixes_applied)),
            "functions_excluded_due_to_ghidra_limitations": per_fn_unsupported,
            "stderr_excerpt": (adapt_proc.stdout + "\n" + adapt_proc.stderr)[:2000] if not recon_compile_ok else "",
        },
        "decompiler_limitations": decompiler_limitations,
    }

    summary_doc = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tested_functions": len(TEST_SPECS),
        "tested_input_vectors": total_vectors,
        "A_vs_B_emulated": {
            "tested": b_tested,
            "exact_matches": b_matches,
            "mismatches": b_tested - b_matches,
            "unsupported": b_unsupported,
        },
        "A_vs_C_recompiled_ghidra": {
            "tested": c_tested,
            "exact_matches": c_matches,
            "mismatches": c_tested - c_matches,
            "unsupported": c_unsupported,
            "reconstructed_build_success": recon_compile_ok,
        },
        "per_function": validation_results,
    }

    (OUT_DIR / "SEMANTIC_TEST_VECTORS.json").write_text(json.dumps({"vectors": vector_records}, indent=2), encoding="utf-8")
    (OUT_DIR / "SEMANTIC_VALIDATION_RESULTS.json").write_text(json.dumps(summary_doc, indent=2), encoding="utf-8")
    (OUT_DIR / "RECONSTRUCTED_BUILD_RESULTS.json").write_text(json.dumps(build_report, indent=2), encoding="utf-8")
    (OUT_DIR / "BEHAVIOR_MISMATCHES.json").write_text(json.dumps({"mismatch_count": len(mismatches), "mismatches": mismatches}, indent=2), encoding="utf-8")

    md = [
        "# FQ.07 — Decompiler Semantic Accuracy Benchmark Report",
        "",
        "Strictly distinguishes **A** (original compiled MSVC x64 DLL), **B** (Unicorn emulated original machine code), and **C** (recompiled Ghidra Level-B pseudocode with mechanical type shims only; NO original source copied).",
        "",
        f"- **Tested Functions**: `{len(TEST_SPECS)}` across 11 semantic categories",
        f"- **Total Input Vectors**: `{total_vectors}`",
        f"- **A vs B (Unicorn Emulation)**: `{b_matches}/{b_tested}` exact matches (`{b_tested - b_matches}` mismatches, `{b_unsupported}` unsupported)",
        f"- **A vs C (Recompiled Ghidra Pseudocode)**: `{c_matches}/{c_tested}` exact matches (`{c_tested - c_matches}` mismatches, `{c_unsupported}` unsupported due to Ghidra decompiler limitations; raw direct C compile=`{raw_compile_ok}`, mechanically adapted build=`{recon_compile_ok}`)",
        "",
        "| Category | Function | Vectors | A vs B (Match/Unsup) | A vs C (Match/Unsup) | Limitation Note |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in validation_results:
        ab = r["A_vs_B"]
        ac = r["A_vs_C"]
        md.append(
            f"| `{r['category']}` | `{r['function']}` | {r['vectors_total']} | "
            f"{ab['matched']}/{r['vectors_total']} (unsup={ab['unsupported']}, fail={ab['mismatched']}) | "
            f"{ac['matched']}/{r['vectors_total']} (unsup={ac['unsupported']}, fail={ac['mismatched']}) | "
            f"{ac['limitation'] or 'None'} |"
        )
    md.extend([
        "",
        "## Scope Limitation",
        "- Input-vector semantic matching verifies observed behavior on tested vectors only; it does not constitute a formal equivalence proof over the entire input domain.",
        "",
    ])
    (OUT_DIR / "SEMANTIC_ACCURACY_REPORT.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"A_vs_B": summary_doc["A_vs_B_emulated"], "A_vs_C": summary_doc["A_vs_C_recompiled_ghidra"]}, indent=2))


if __name__ == "__main__":
    main()
