# Win-Arch 3.1 RC Closure — Full Decompilation Coverage Report

| Fixture | Before Exported (150 Cap) | After Discovered | Eligible | Attempted | Decompiled | Failed | Timeout | Coverage (of Eligible) | User MAP Recall (Before -> After) | RTTI (Before -> After) | Capstone↔Rizin Insn CV |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `native_core_msvc_x86_release` | 150 | 590 | 590 | 590 | 590 | 0 | 0 | 100.0% | 0.7273 -> 0.8182 | 4 -> 4/4 | `CROSS_VALIDATED` (40 insns, 0 mismatches) |
| `native_core_msvc_x64_release` | 150 | 550 | 550 | 550 | 550 | 0 | 0 | 100.0% | 0.7 -> 0.8 | 1 -> 4/4 | `CROSS_VALIDATED` (40 insns, 0 mismatches) |
| `gui_dialog_msvc_x86_release` | 150 | 428 | 428 | 428 | 428 | 0 | 0 | 100.0% | 0.25 -> 0.25 | 2 -> 2/2 | `CROSS_VALIDATED` (40 insns, 0 mismatches) |
| `native_core_clang_x64_release` | None | 95 | 95 | 95 | 95 | 0 | 0 | 100.0% | None -> None | 0 -> 0/0 | `CROSS_VALIDATED` (28 insns, 0 mismatches) |

## >1,000-Function Regression Check (`many_functions_1024_msvc_x64.exe`)
- Ground-truth MSVC MAP user functions: `1025` (all MAP: `1556`)
- Ghidra full inventory discovered: **`1533`** (`truncated=False`) even when `max_functions=25` (`25` decompiled + `1508` accounted `NOT_ATTEMPTED`)
- Rizin full inventory saved: `True` (`raw_total=1030`, `page1=50`, `page2=50`, disjoint=`True`)
- Exceeds 1,000 functions without silent truncation: **`True`**

## Observable Semantic Validation (RC.06)
- `wa_bench_arithmetic(rcx=10, rdx=16)` (`0x1620..0x162e`): expected=`3536884594` (`0xd2d09372`), Unicorn emulated=`3536884594` (`stop_reason=range_end`) -> **`DIRECTLY_VERIFIED`**
