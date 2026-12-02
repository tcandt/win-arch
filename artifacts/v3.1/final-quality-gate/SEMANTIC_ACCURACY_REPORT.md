# FQ.07 — Decompiler Semantic Accuracy Benchmark Report

Strictly distinguishes **A** (original compiled MSVC x64 DLL), **B** (Unicorn emulated original machine code), and **C** (recompiled Ghidra Level-B pseudocode with mechanical type shims only; NO original source copied).

- **Tested Functions**: `12` across 11 semantic categories
- **Total Input Vectors**: `50`
- **A vs B (Unicorn Emulation)**: `47/47` exact matches (`0` mismatches, `3` unsupported)
- **A vs C (Recompiled Ghidra Pseudocode)**: `41/41` exact matches (`0` mismatches, `9` unsupported due to Ghidra decompiler limitations; raw direct C compile=`False`, mechanically adapted build=`True`)

| Category | Function | Vectors | A vs B (Match/Unsup) | A vs C (Match/Unsup) | Limitation Note |
| --- | --- | --- | --- | --- | --- |
| `1_arithmetic` | `sb_arith_ops` | 4 | 4/4 (unsup=0, fail=0) | 4/4 (unsup=0, fail=0) | None |
| `2_bitwise` | `sb_bitwise_ops` | 4 | 4/4 (unsup=0, fail=0) | 4/4 (unsup=0, fail=0) | None |
| `3_signed_comparison` | `sb_signed_cmp` | 5 | 5/5 (unsup=0, fail=0) | 5/5 (unsup=0, fail=0) | None |
| `3_unsigned_comparison` | `sb_unsigned_cmp` | 4 | 4/4 (unsup=0, fail=0) | 4/4 (unsup=0, fail=0) | None |
| `4_conditional_branches` | `sb_branch_classify` | 5 | 5/5 (unsup=0, fail=0) | 5/5 (unsup=0, fail=0) | None |
| `5_switch_statement` | `sb_switch_calc` | 7 | 7/7 (unsup=0, fail=0) | 7/7 (unsup=0, fail=0) | None |
| `6_loops` | `sb_loop_sum` | 4 | 4/4 (unsup=0, fail=0) | 4/4 (unsup=0, fail=0) | None |
| `7_structure_operations` | `sb_struct_eval` | 4 | 4/4 (unsup=0, fail=0) | 4/4 (unsup=0, fail=0) | None |
| `8_function_pointers` | `sb_apply_fnptr` | 3 | 3/3 (unsup=0, fail=0) | 0/3 (unsup=3, fail=0) | unresolved local function-pointer label reference (LAB_/code *) |
| `9_virtual_methods` | `sb_virtual_dispatch` | 3 | 3/3 (unsup=0, fail=0) | 0/3 (unsup=3, fail=0) | references binary-internal global/vtable symbols (::vftable/DAT_/PTR_); unresolved local function-pointer label reference (LAB_/code *) |
| `10_floating_point` | `sb_float_ops` | 3 | 0/3 (unsup=3, fail=0) | 0/3 (unsup=3, fail=0) | references binary-internal global/vtable symbols (::vftable/DAT_/PTR_) |
| `11_buffer_operations` | `sb_buffer_crc_xor` | 4 | 4/4 (unsup=0, fail=0) | 4/4 (unsup=0, fail=0) | None |

## Scope Limitation
- Input-vector semantic matching verifies observed behavior on tested vectors only; it does not constitute a formal equivalence proof over the entire input domain.
