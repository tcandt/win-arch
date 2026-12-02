# Verification — WinArch-MCP 3.1.0 (RELEASE_CANDIDATE)

Verified on Windows 11 x64 (`Windows-11-10.0.26200-SP0`), Python `3.14.5`, on `2026-12-02` (branch `feat/win-arch-3.1`, baseline `8f462064acdfcf652351e32da3278811db044f91`).

## 3.1.0 Validation Summary (2026-12-02)

- **Release Decision**: `RELEASE_CANDIDATE` (all 6 acceptance gates A–F `VERIFIED`; see Known Limitations below).
- **Full Test Suite**: **93/93 passed**, `0` failed, `0` errors, `0` skipped in `91.233s` (`artifacts/v3.1/final/TEST_RAW.log`).
- **MCP Tool Catalog**: **30 `wa_*` tools** and **8 `skill://` prompts/resources** verified via both in-process FastMCP client, SSE transport, and stdio JSON-RPC (source mode and frozen EXE mode).
- **P0 Critical Fixes Verified**:
  - **P0.01**: Ghidra `12.2` Headless (with portable JDK 25) runs directly inside `wa_auto_analyze(depth="deep")` on owned MSVC PE32, PE64, and PE32 GUI fixtures (`150` exported functions per fixture).
  - **P0.02**: Strict `PipelineStatus` / `EngineStatus` contract verified; skipped/unavailable engines never inflate `engines_succeeded`; missing required engine marks `deep` pipeline `PARTIAL`/`BLOCKED`.
  - **P0.03**: All 7 RetDec regression cases pass; live RetDec probe accurately detects `0xC0000135` (`STATUS_DLL_NOT_FOUND` — missing OpenSSL 1.1 `libcrypto-1_1-x64.dll`) as `UNAVAILABLE`.
  - **P0.04**: Global SHA-256 artifact validation & `artifact_manifest.json` verified across runs.
- **Unified Binary Address Space**: PE32, PE64, ELF32 (`e_entry` via `PT_LOAD`), ELF64 (`e_entry` via `PT_LOAD`), virtual-only section rejection, out-of-range offset rejection, and malformed header rejection verified.
- **Ground-Truth Benchmarks (`benchmarks/`)**:
  - `native_core_msvc_x86_release.exe`: Exports `4/4`, Imports `2/2`, C++ RTTI `4/4` (`8` VTables), Ghidra `150` (`97.33%` precision vs MSVC `.map`), Rizin `43` (`97.67%` precision vs `.map`), `20` exact Ghidra↔Rizin RVA matches, `0` structural disagreements.
  - `native_core_msvc_x64_release.exe`: Exports `4/4`, Imports `2/2`, C++ RTTI PE64 `1/4` concrete COL (`7` total types, `8` VTables), Ghidra `150` (`100.0%` precision vs `.map`), Rizin `6` (`100.0%` precision vs `.map`), `6/6` exact matches, `0` disagreements.
  - `gui_dialog_msvc_x86_release.exe`: Imports `4/4`, C++ RTTI `2/2` (`4` VTables), PE Resources `3/3` (`RT_DIALOG`, `RT_STRING`, `RT_VERSION`), Ghidra `150` (`96.67%` precision vs `.map`), Rizin `40` (`97.50%` precision vs `.map`), `26` exact matches, `0` disagreements.
  - `native_core_clang_x64_release.exe`: Exports `4/4`, Imports `2/2`, Rizin `102`, `cpp_classes: NOT_APPLICABLE` (Itanium ABI — no fabricated MSVC RTTI).
- **Portable EXE (`dist-v3.1/winarch-mcp.exe`)**: `111.46 MiB` (`SHA-256: 26be9b6624271466e410bc51c09b9c048060f3becb75f1d226b10588c02d9b1a`). Verified from `%TEMP%`: `--version`, `check` (valid JSON), stdio JSON-RPC (`30` tools), live bundled `wa_disassemble` (Capstone), `wa_inspect_binary` (LIEF), `wa_yara_scan` (YARA-X), `wa_inspect_pe`, `wa_engine_registry`.
- **Supply Chain Lockfiles**: `engines.lock.json` (`13/13` verified via `scripts/install_all_engines.ps1 -VerifyOnly`), `requirements.lock` (`109` pinned packages), `pip check` clean.

### Known Limitations (3.1.0)
1. RetDec Windows v5.0 dynamically requires `libcrypto-1_1-x64.dll` (OpenSSL 1.1, not bundled upstream) and is honestly reported `UNAVAILABLE` (`missing_runtime_dll`) until supplied.
2. `angr` and `triton-library` remain source-mode (`.venv`) engines and are intentionally excluded from the onefile `winarch-mcp.exe` bundle.
3. Portable EXE was verified from an external working directory on the Windows 11 x64 development host, not in a separate clean Windows VM.
4. `.github/workflows/ci.yml` has not executed remotely on GitHub Actions yet (awaiting push authorization).
5. Live Mach-O and ARM64 compiled binary fixtures were not built on this Windows x64 host (`NOT_TESTED`).
6. Final verification was a structured second-pass self-audit of raw logs, hashes, and diffs.

### Reproduce 3.1.0 Verification
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -VerifyOnly
powershell -ExecutionPolicy Bypass -File .\benchmarks\build_benchmarks.ps1
.\.venv\Scripts\python.exe benchmarks\run_benchmarks.py
$env:WINARCH_DISTPATH = "dist-v3.1"; cmd.exe /c build_exe.bat
.\.venv\Scripts\python.exe scripts\generate_final_v31_delivery.py
```

Raw delivery artifacts and checksums: `artifacts/v3.1/final/` (`SHA256SUMS.txt`).

---

## Previous Verification History (2.0.0 & 1.0.0)

### 2.0.0 validation (2026-11-30)
- 26 source tests passed, including all 11 named MCP tools and four skill resources.
- Real Frida loader hooks recorded API calls on a test-owned Python fixture process.
- Real pe-sieve64 scanned a separate test-owned process; Unicorn executed x86/x64 PE fixtures via isolated non-CFG worker `tools/winarch-emulator.exe`.
- Ghidra 12.2 Headless smoke test exported loader function `004023B0` using portable JDK 25.

### 1.0.0 validation
- Clean `.venv` created; 16 source tests and 5 frozen protocol tests passed; Ghidra 12.2, Temurin JDK 21/25, x64dbg snapshot, and x32dbg/x64dbg MCP plugins verified.
