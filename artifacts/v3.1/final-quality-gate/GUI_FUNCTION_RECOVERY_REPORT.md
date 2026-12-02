# FQ.03 — GUI Function Recovery & User Recall Root-Cause Report

## Why Baseline `gui_dialog_msvc_x86_release` Reported `1/4 (25.0%)`
1. **Benchmark Ground-Truth Bug (`INCORRECT_GROUND_TRUTH`)**: `parse_msvc_map` in `run_rc_closure_suite.py` matched only `f   ` rows and ignored `f i` (COMDAT/inline) rows, dropping `MainDialogController::handle_command` (`0x1110`), `MainDialogController::controller_name` (`0x1100`), and `MainDialogController::scalar_deleting_destructor` (`0x1010`), all of which ARE emitted in `.text` and WERE discovered by Ghidra. True unique emitted user RVAs = **7** (8 MAP symbol rows with 1 COMDAT alias pair `??_E`/`??_G`), so Ghidra's pre-fix recall was **4/7 (57.14%)**, not `1/4 (25.0%)`.
2. **True Discovery Misses (`MISSED_DISCOVERY`)**: Ghidra and Rizin both missed 3 functions that have **no direct `call` instruction**:
   - `WinArchDialogProc` (`0x1030`): Passed as `lpDialogFunc` pointer (`push 0x401030`) to `USER32.dll!DialogBoxParamW` at `0x401202`.
   - `??__Eg_controller@@YAXXZ` (`0x1000`): Dynamic initializer stored in `.CRT$XCU` (`0x40f12c`) and invoked indirectly by CRT `_initterm`.
   - `??__Fg_controller@@YAXXZ` (`0xe210`): `atexit` destructor passed as `push 0x40e210` inside `0x401000` (1-instruction `ret 0` body).
3. **Inlined Constructor (`FULLY_INLINED` / Constant-Initialized)**: `MainDialogController::MainDialogController(0x10)` has no emitted symbol in the MAP because MSVC constant-initialized `g_controller` directly in `.data` (`0x416000`).

## Post-Fix Verification (`gui_dialog_msvc_x86_release.exe`)
- True emitted unique user RVAs: `7` (legacy non-COMDAT denominator was `4`)
- Ghidra User Recall (legacy denominator): `100.0%` (`4/4`)
- Ghidra User Recall (true unique emitted denominator): **`100.0%` (`7/7`)**
- Rizin (`aaa`) discovered functions: `407` (`3/7` user recall)
- Validated callbacks recovered by `callback_initializer_scanner`:
  - `0x1030` (`DialogProc` via `USER32.dll!DialogBoxParamW`, mechanism=`x86_push_before_DialogBoxParamW`, confidence=`DIRECTLY_VERIFIED`)
  - `0x1c80` (`ExceptionFilter` via `KERNEL32.dll!SetUnhandledExceptionFilter`, mechanism=`x86_push_before_SetUnhandledExceptionFilter`, confidence=`DIRECTLY_VERIFIED`)
