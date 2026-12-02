# Verification — WinArch-MCP 3.1.0 (RELEASE_CANDIDATE — RC Closure Complete)

Verified on Windows 11 x64 (`Windows-11-10.0.26200-SP0`), Python `3.14.5`, on `2026-12-02` (branch `feat/win-arch-3.1`, baseline `8f462064acdfcf652351e32da3278811db044f91`).

## 3.1.0 RC Closure Validation Summary (2026-12-02)

- **Release Decision**: `RELEASE_CANDIDATE` (Host verification closed: Gates A–D `VERIFIED`, Gate E `PARTIAL` with PE32/PE64/`.NET`/`ELF64` verified and Android/Mach-O/ARM64 honestly `NOT_TESTED`, Gate F host-verified with clean Windows VM + remote CI pending promotion to `RELEASED`).
- **Full Test Suite**: **96/96 passed**, `0` failed, `0` errors, `0` skipped in `44.335s` (`artifacts/v3.1/rc-closure/RC_TEST_RAW.log`).
- **MCP Tool Catalog**: **30 `wa_*` tools** and **8 `skill://` prompts/resources** verified in both Source Mode and Frozen Portable EXE Mode (`dist-v3.1/winarch-mcp.exe`).
- **Uncapped Full Decompilation & Zero Silent Truncation (`RC.02`–`RC.04`)**:
  - Removed the `150`-function cap (`WinArchExportC.java` `max == 0` unlimited mode + uncapped `FULL_FUNCTION_INVENTORY.json`, `FUNCTION_STATUS_MATRIX.json`, `DECOMPILATION_COVERAGE.json`, `DECOMPILATION_FAILURES.json`; Rizin `full_inventory.json` + pagination).
  - `native_core_msvc_x86_release.exe`: **`590/590` (100.0%)** decompiled (up from `150`), user MAP recall `0.7273 -> 0.8182` (`9/9` written user C++ functions; remaining 2 MAP symbols are compiler EH handlers), `4/4` RTTI, `43/43` Ghidra↔Rizin RVA matches, `CROSS_VALIDATED` (`40` insns, `0` mismatches).
  - `native_core_msvc_x64_release.exe`: **`550/550` (100.0%)** decompiled (`100.0%` precision vs `.map`), user MAP recall `0.70 -> 0.80` (`8/8` written user C++ functions), PE64 RTTI **`1/4 -> 4/4`**, `6/6` Ghidra↔Rizin RVA matches, `CROSS_VALIDATED` (`40` insns, `0` mismatches).
  - `gui_dialog_msvc_x86_release.exe`: **`428/428` (100.0%)** decompiled, `2/2` RTTI, `3/3` PE Resources, `40/40` Ghidra↔Rizin RVA matches, `CROSS_VALIDATED` (`40` insns, `0` mismatches).
  - `native_core_clang_x64_release.exe`: **`95/95` (100.0%)** decompiled in `deep` mode, `95/95` Ghidra↔Rizin RVA matches, `CROSS_VALIDATED` (`28` insns, `0` mismatches).
  - **`>1,000`-Function Regression (`many_functions_1024_msvc_x64.exe`)**: MSVC MAP `1,025` user / `1,556` total functions; Ghidra enumerated **`1,533`** functions (`truncated=false`) even when decompile cap was `25` (`25` decompiled + `1,508` accounted `NOT_ATTEMPTED`); Rizin enumerated **`1,030`** functions with disjoint pagination (`50` + `50`) and saved `full_inventory.json`.
- **Complete PE64 C++ Class Graph (`RC.05`)**:
  - `pe64_class_hierarchy_rtti_on.exe`: **`5/5`** user classes recovered (`ICoreNode`, `ISerializable`, `AbstractWorker`, `NetworkWorker`, `StorageWorker`) including virtual & multiple inheritance edges (`8` hierarchy edges, `8` VTables).
  - `pe64_class_hierarchy_rtti_off.exe`: **`0/5`** false-positive user classes (only prebuilt static CRT exception RTTI remains).
- **Independent Cross-Validation & Observable Semantic Validation (`RC.06`)**:
  - `cross_validation/instructions.py` cross-validates Capstone vs Rizin instruction boundaries, lengths, normalized mnemonics, and branch targets (distinguishing `REPRESENTATION_DIFFERENCE` vs `CONFIRMED_MISMATCH`, separate from disk-byte integrity).
  - Unicorn semantic check on `wa_bench_arithmetic(rcx=10, rdx=16)` (`0x1620..0x162e`): expected `3536884594` (`0xd2d09372`), emulated `3536884594` (`stop_reason=range_end`) -> **`DIRECTLY_VERIFIED`**.
- **Portable Frozen EXE 30/30 Tool Matrix (`RC.08`)**:
  - `dist-v3.1/winarch-mcp.exe` (`116,884,990` bytes, `SHA-256: 31c4b61d471e3b0b396a06380cc7eac7000bb08ef3467d06357f8a5b87a3aac9`) + isolated `tools/winarch-emulator.exe`.
  - **30/30** unique MCP tools exercised across 32 frozen calls from a Unicode + space temp directory (`WinArch Test Tiếng Việt \gui dialog mẫu.exe`): **`19` `VERIFIED_OPERATIONAL`** (including `wa_auto_analyze(fast/standard/deep)` with Ghidra Headless, `wa_query_evidence` SQLite, `wa_ghidra_query`, `wa_ghidra_export_c`, `wa_emulate_slice` worker isolation, `wa_extract_dotnet_source`, `wa_analyze_cpp_classes`, `wa_inspect_binary`/`wa_disassemble` on ELF64) + **`10` `CONTRACT_VERIFIED`** + **`3` honest `UNAVAILABLE_VERIFIED` / `SOURCE_MODE_ONLY_VERIFIED`**, **`0` failures**.
- **Live Multi-Format Benchmarks (`RC.09`)**:
  - `.NET` (`DotNetBench.exe` + `DotNetBenchLib.dll` via `csc.exe` + ILSpy): **`5/5`** symbols recovered (`VERIFIED`).
  - `ELF64` (`freestanding_elf64.elf` via `clang` + `ld.lld`): LIEF + Capstone (`15` insns) + Rizin (`3` funcs) + Ghidra (`3/3` decompiled) + `capa` honestly `UNSUPPORTED` (`VERIFIED`).
  - Android APK & Mach-O/ARM64 live compiled fixtures: honestly **`NOT_TESTED`** (SDK/cross-linkers absent on this host).
- **Full Process-Tree Performance (`RC.10` — `psutil` recursive tree RSS, distinct from `tracemalloc`)**:
  - Deep uncapped pipelines: `47.2s–106.5s` wall-clock, peak Python RSS `89.5–105.0 MB`, peak full process-tree RSS **`1,038.5–1,136.2 MB`** (incl. `java.exe`, `decompile.exe`, `capa.exe`, `floss.exe`, `rizin.exe`, `diec.exe`).
- **Supply Chain Lockfiles**: `engines.lock.json` (`13/13` verified via `scripts/install_all_engines.ps1 -VerifyOnly`), `requirements.lock` (`109` pinned packages), `pip check` clean.

Raw RC Closure artifacts and checksums: `artifacts/v3.1/rc-closure/` (`SHA256SUMS.txt` — 20 verified files) and baseline delivery `artifacts/v3.1/final/`.

### Known Limitations & Open Release Blockers (`artifacts/v3.1/rc-closure/RELEASE_BLOCKERS.md`)
1. RetDec Windows v5.0 dynamically requires `libcrypto-1_1-x64.dll` (OpenSSL 1.1, EOL, not bundled upstream) and is honestly reported `UNAVAILABLE` (`missing_runtime_dll`).
2. `angr` and `triton-library` remain source-mode (`.venv`) engines (`WinArch Portable Core` vs `Full` profile split).
3. Clean-machine Windows VM deployment verification is `NOT_TESTED` (verified from an isolated Unicode temp directory on the developer Windows 11 x64 host).
4. `.github/workflows/ci.yml` has not executed remotely on GitHub Actions yet (awaiting push authorization).
5. Live compiled Android APK, Mach-O, and ARM64 fixtures are `NOT_TESTED` on this Windows x64 host.

### Reproduce 3.1.0 RC Closure Verification
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -VerifyOnly
.\.venv\Scripts\python.exe scripts\run_rc_closure_suite.py
$env:WINARCH_DISTPATH = "dist-v3.1"; cmd.exe /c build_exe.bat
.\.venv\Scripts\python.exe scripts\verify_portable_30_tools.py
.\.venv\Scripts\python.exe scripts\finalize_rc_closure_reports.py
```

---

## Previous Verification History (2.0.0 & 1.0.0)

### 2.0.0 validation (2026-11-30)
- 26 source tests passed, including all 11 named MCP tools and four skill resources.
- Real Frida loader hooks recorded API calls on a test-owned Python fixture process.
- Real pe-sieve64 scanned a separate test-owned process; Unicorn executed x86/x64 PE fixtures via isolated non-CFG worker `tools/winarch-emulator.exe`.
- Ghidra 12.2 Headless smoke test exported loader function `004023B0` using portable JDK 25.

### 1.0.0 validation
- Clean `.venv` created; 16 source tests and 5 frozen protocol tests passed; Ghidra 12.2, Temurin JDK 21/25, x64dbg snapshot, and x32dbg/x64dbg MCP plugins verified.
