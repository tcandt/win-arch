# Win-Arch 3.1 RC Closure Report

- **Version**: `3.1.0` (`RELEASE_CANDIDATE` — host verification closed; clean VM + remote CI pending promotion to `RELEASED`)
- **Branch**: `feat/win-arch-3.1`
- **Generated (UTC)**: `2026-12-02T08:42:11.546915+00:00`
- **Unit Test Suite**: **`96/96 PASS`** (`0` skipped, `0` failed, `0` errors, `44.335s`)
- **Portable EXE**: `dist-v3.1/winarch-mcp.exe` (`116884990` bytes, SHA-256 `31c4b61d471e3b0b396a06380cc7eac7000bb08ef3467d06357f8a5b87a3aac9`)

## Release Gate Verdict Matrix (Gates A–F)

| Gate | Objective | Status | Key Raw Evidence |
| --- | --- | --- | --- |
| **Gate A** | Full Decompilation & Zero Truncation (>1,000 funcs) | **VERIFIED** | 4/4 core benchmarks `100.0%` decompiled (`590/590`, `550/550`, `428/428`, `95/95`); `many_functions_1024`: Ghidra `1533` funcs (`truncated=False`), Rizin `1030` funcs |
| **Gate B** | PE64 C++ Class Graph & RTTI (ON vs OFF) | **VERIFIED** | `native_core_x64`: `1/4 -> 4/4`; `pe64_class_hierarchy`: `5/5` (virtual + multiple inheritance, 8 edges, 8 VTables); RTTI OFF: `0/5` false positives |
| **Gate C** | Independent Cross-Validation & Semantic Check | **VERIFIED** | Capstone↔Rizin `CROSS_VALIDATED` (`0` mismatches on all 4 benchmarks); Unicorn `wa_bench_arithmetic(10,16)=3536884594` (`0xd2d09372`, `DIRECTLY_VERIFIED`) |
| **Gate D** | Portable Frozen EXE 30/30 Tool Matrix | **VERIFIED** | `30/30` tools exercised in `dist-v3.1/winarch-mcp.exe`: `19` operational calls + `10` contract + `3` honest unavailable/source-only, `0` failures |
| **Gate E** | Live Multi-Format Benchmarks | **PARTIAL** | PE32/PE64 (`VERIFIED`), `.NET` ILSpy `5/5` (`VERIFIED`), `ELF64` LIEF+Capstone+Rizin+Ghidra (`VERIFIED`); Android APK & Mach-O/ARM64 honestly `NOT_TESTED` |
| **Gate F** | Reproducibility, Process-Tree Perf & Clean Env | **PARTIAL_HOST_VERIFIED_CLEAN_VM_NOT_TESTED** | Full `psutil` process-tree RSS (`1038–1144 MB` peak incl. JVM/Ghidra/capa/FLOSS); `96/96` tests PASS; clean VM & remote CI `NOT_TESTED` |

## Process-Tree Performance Summary (RC.10 — `psutil` Full Tree vs `tracemalloc`)

| Fixture | Mode | Wall Clock | Python Self CPU | Peak Python RSS | Peak Children RSS | Peak Process-Tree RSS | Peak Tree Private |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `native_core_msvc_x86_release` | `deep_full_uncapped` | 106.518s | 7.828s | 100.09 MB | 943.92 MB | **1038.51 MB** | 2379.11 MB |
| `native_core_msvc_x64_release` | `deep_full_uncapped` | 91.09s | 6.719s | 103.81 MB | 1029.61 MB | **1131.74 MB** | 1234.76 MB |
| `gui_dialog_msvc_x86_release` | `deep_full_uncapped` | 90.603s | 6.656s | 104.96 MB | 999.59 MB | **1103.27 MB** | 2384.5 MB |
| `native_core_clang_x64_release` | `deep_full_uncapped` | 47.173s | 3.281s | 104.68 MB | 993.41 MB | **1097.91 MB** | 1237.52 MB |
| `many_functions_1024_msvc_x64` | `ghidra_full_inventory_plus_bounded_25_decompile` | 40.581s | 3.203s | 89.54 MB | 1049.87 MB | **1136.21 MB** | 1229.29 MB |

## Open Release Blockers (Before Promoting `RELEASE_CANDIDATE` -> `RELEASED`)
See `RELEASE_BLOCKERS.md` for full details:
1. RetDec Windows v5.0 missing `libcrypto-1_1-x64.dll` (`UNAVAILABLE` — non-blocking for Primary Ghidra Decompiler).
2. Clean Windows VM deployment test (`NOT_TESTED` on developer workstation).
3. Remote GitHub Actions CI run (`NOT_TESTED` until user authorizes branch push).
4. Live compiled Android APK & Mach-O/ARM64 fixtures (`NOT_TESTED` — SDK/cross-linkers absent).
