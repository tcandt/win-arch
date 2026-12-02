# Win-Arch 3.1.0 — Canonical Quality Gate Report

- **Release Decision**: `RELEASE_CANDIDATE`
- **Branch**: `feat/win-arch-3.1` | **Source Commit**: `a81df11bb1fdbdc7d7f752b38a800838d375c11e` | **Build Commit**: `a81df11bb1fdbdc7d7f752b38a800838d375c11e`
- **Generated (UTC)**: `2026-12-02T10:17:38.536101+00:00`
- **Unit Test Suite**: **`108/108 PASS`** (`ok=True`, `exit_code=0`, `0` skipped, `0` failed, `0` errors, `43.765s`)
- **Portable EXE**: `C:\Users\TINH-NGUYEN\Music\mcp\dist-v3.1\winarch-mcp.exe` (`116912192` bytes, SHA-256 `f291a5d1362133d0f7f1bcff5561b2794815defcd7736d34a25652d2fb0f6139`)

## Release Gate Verdict Matrix

| Gate | Status | Summary |
| --- | --- | --- |
| `FQ01_Report_Integrity_And_Test_Exit_Code` | **VERIFIED** | `{"unit_tests": "108/108 PASS (exit_code=0)", "rc_closure_contradictions_diagnosed": 5}` |
| `FQ02_Large_Binary_Full_Decompilation` | **VERIFIED** | `{"fixtures": ["many_functions_1024_msvc_x64: 1533/1533", "many_functions_5000_msvc_x64: 15960/15960", "many_functions_10000_msvc_x64: 26060/26060"], "checkpoint_resume": "VERIFIED"}` |
| `FQ03_User_Function_Recall_Root_Cause` | **VERIFIED** | `{"fixtures": ["native_core_msvc_x86_release: 0.9032->0.9032", "native_core_msvc_x64_release: 0.8667->0.8667", "gui_dialog_msvc_x86_release: 0.5714->1.0"]}` |
| `FQ04_Class_Graph_And_Type_Recovery` | **VERIFIED** | `{"pe64_hierarchy_rtti_on": "5/5 (direct=5, transitive=2, total=7, vftables=8)", "pe32_pe64_parity": true, "type_checks": 4}` |
| `FQ05_GUI_Architecture_Benchmark` | **VERIFIED** | `{"targets": ["gui_arch_msvc_x86_release", "gui_arch_msvc_x64_release"], "mfc_in_env": "NOT_INSTALLED_DOCUMENTED"}` |
| `FQ06_Full_Scope_Cross_Validation` | **VERIFIED** | `{"fixtures_full_cv": 5, "total_confirmed_mismatches": 0}` |
| `FQ07_Decompiler_Semantic_Accuracy` | **VERIFIED** | `{"A_vs_B": "47/47 match (unsup=3, fail=0)", "A_vs_C": "41/41 match (unsup=9, fail=0)"}` |
| `FQ08_Portable_Unique_Tool_Matrix` | **VERIFIED** | `{"unique_tools_registered": 30, "unique_operational": 24, "unique_contract_only": 3, "unique_source_mode_only": 2, "unique_unavailable": 1, "core_operational": 17}` |
| `FQ09_Secondary_Decompiler` | **OPTIONAL_UNAVAILABLE** | `{"decision": "KEEP_RETDEC_AS_OPTIONAL_UNAVAILABLE_PROVIDER"}` |
| `FQ10_Live_Formats_And_Clean_Env` | **VERIFIED** | `{"android_apk_live": true, "unicode_and_no_venv_path": true, "clean_vm_status": "AVAILABLE_NOT_LAUNCHED", "remote_ci_status": "NOT_TESTED"}` |

## Process-Tree Performance Summary

| Fixture | Mode | Wall Clock | Python CPU | Peak Process-Tree RSS | Peak Tree Private |
| --- | --- | --- | --- | --- | --- |
| `many_functions_1024_msvc_x64` | `full_uncapped_decompile` | 41.001s | 2.344s | **1113.27 MB** | 1220.94 MB |
| `many_functions_5000_msvc_x64` | `full_uncapped_decompile` | 204.581s | 12.125s | **1388.91 MB** | 1299.1 MB |
| `many_functions_10000_msvc_x64` | `full_uncapped_decompile` | 282.679s | 17.094s | **1481.52 MB** | 1386.0 MB |

## Release Blockers & Scope Limitations
1. Clean Windows VM / Sandbox verification: AVAILABLE_NOT_LAUNCHED on developer workstation (standalone execution verified from isolated Unicode temp directory with .venv stripped from PATH).
2. Remote GitHub Actions CI run: NOT_TESTED (branch feat/win-arch-3.1 not pushed without explicit user approval).
3. Optional RetDec v5.0 secondary decompiler: KEEP_RETDEC_AS_OPTIONAL_UNAVAILABLE_PROVIDER (missing EOL libcrypto-1_1-x64.dll; excluded from mandatory Windows Core).
4. Optional MFC & Mach-O/ARM64 live fixtures: MFC headers absent in VS Build Tools; Mach-O/ARM64 cross-linkers absent on Windows x64 host (excluded from Windows Core).
