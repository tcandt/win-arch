# Win-Arch 3.1 — Ground-Truth Benchmark Report

Generated: `2026-12-02T07:35:06.691122+00:00`

| Fixture | Arch | Compiler | Exports | Imports | C++ RTTI Classes | VTables | Ghidra Exported (Precision vs MAP) | Rizin Discovered (Precision vs MAP) | Duration (s) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `native_core_msvc_x86_release` | `x86` | MSVC x86 (/O2 /GR /EHsc /MT) | 4/4 | 2/2 | 4/4 (total=10) | 8 | 150 (P=0.9733) | 43 (P=0.9767) | 116.592 | `VERIFIED` |
| `native_core_msvc_x64_release` | `x64` | MSVC x64 (/O2 /GR /EHsc /MT) | 4/4 | 2/2 | 1/4 (total=7) | 8 | 150 (P=1.0) | 6 (P=1.0) | 113.005 | `VERIFIED` |
| `gui_dialog_msvc_x86_release` | `x86` | MSVC x86 GUI (/O2 /GR /SUBSYSTEM:WINDOWS + RC) | 0/0 | 4/4 | 2/2 (total=5) | 4 | 150 (P=0.9667) | 40 (P=0.975) | 126.444 | `VERIFIED` |
| `native_core_clang_x64_release` | `x64` | LLVM-MinGW clang++ x64 (-O2) | 4/4 | 2/2 | 0/0 (total=0) | 0 | N/A | N/A | 23.557 | `VERIFIED` |

## Denominator Notes
- Precision is computed against **all function symbols in the MSVC linker `.map` file** (`ghidra_matched_in_all_map / ghidra_exported_count`).
- `user_obj_functions_count` counts functions originating from the fixture's own `.obj` (excluding statically linked CRT `/MT` functions); because Ghidra export is capped at `max_ghidra_functions=150` while static `/MT` CRT contains hundreds of runtime functions, recall vs user `.obj` reflects bounded export budget.
- Ground truth is extracted independently from MSVC `.map` files and original C++ source, NEVER from decompiler output.
