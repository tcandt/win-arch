# Changelog

## [3.1.0] — 2026-12-02

### RC Closure Upgrades (3.1.0-rc-closure — 2026-12-02)
- **Uncapped Full Decompilation & Zero Truncation**: Removed the `150`-function export limit in `WinArchExportC.java` (`max_functions=0` unlimited default in `deep` mode) and added uncapped `FULL_FUNCTION_INVENTORY.json`, `FUNCTION_STATUS_MATRIX.json`, `DECOMPILATION_COVERAGE.json`, and `DECOMPILATION_FAILURES.json` plus Rizin `full_inventory.json` with pagination. Verified `100.0%` decompilation across all 4 core benchmarks (`590/590`, `550/550`, `428/428`, `95/95`) and `1,533` Ghidra / `1,030` Rizin functions without truncation on `many_functions_1024_msvc_x64.exe`.
- **Complete PE64 C++ Class Graph (`adapters/cpp_classes.py`)**: Upgraded PE64 RTTI recovery to reconstruct full inheritance graphs (concrete classes + abstract/base classes + virtual & multiple inheritance edges + VTables), raising `native_core_msvc_x64_release` from `1/4 -> 4/4` and passing dedicated RTTI ON (`5/5`) vs RTTI OFF (`0/5` false positives) checks.
- **Independent Instruction Cross-Validation & Semantic Check**: Rewrote `cross_validation/instructions.py` to compare Capstone vs Rizin instruction boundaries, lengths, normalized mnemonics, and branch targets (distinguishing `REPRESENTATION_DIFFERENCE` from `CONFIRMED_MISMATCH`), plus observable Unicorn emulation verification (`wa_bench_arithmetic(10,16) == 3536884594`).
- **Honest `capa` Unsupported-OS Classification**: `adapters/capa_analyzer.py` now classifies capa exit codes `11/12/13/14/18` (`UnsupportedFormat`/`UnsupportedOs`) as `UNSUPPORTED` instead of `FAILED`.
- **Portable 30/30 Tool Matrix & Live Formats**: Verified `30/30` MCP tools inside frozen `dist-v3.1/winarch-mcp.exe` (`0` failures, including Unicode+space paths, `deep` Ghidra Headless, SQLite Evidence DB, isolated Unicorn worker), live `.NET` (`5/5` ILSpy), live `ELF64`, and `psutil` full process-tree RSS measurement (`96/96` tests passing).

### Critical Bug Fixes (P0)
- **P0.01 — Ghidra Headless in Deep Pipeline**: Integrated real `_headless_export_c` execution as the required Primary Decompiler in `wa_auto_analyze(depth="deep")` for native PE/ELF/Mach-O binaries, recording command, Ghidra version, portable Java version, duration, function inventory, and validated artifact manifest.
- **P0.02 — Strict Pipeline Result Semantics**: Eliminated unconditional `ok: true` false success in `orchestrator.py`. Added `PipelineStatus` (`SUCCESS`, `PARTIAL`, `FAILED`, `BLOCKED`, `CANCELLED`) and `EngineStatus` (`SUCCESS`, `FAILED`, `TIMEOUT`, `UNAVAILABLE`, `UNSUPPORTED`, `SKIPPED`, `CANCELLED`, `INVALID_OUTPUT`, `NOT_APPLICABLE`), separating `report_generated` from `analysis_completed`. Skipped and unavailable engines are never counted in `engines_succeeded`.
- **P0.03 — RetDec Output Validation**: `adapters/retdec.py` now validates C output existence, non-empty size, UTF-8 readability, and C syntax presence before returning `SUCCESS`. Detects Windows `0xC0000135` (`STATUS_DLL_NOT_FOUND`, missing OpenSSL 1.1 `libcrypto-1_1-x64.dll`) as `UNAVAILABLE`.
- **P0.04 — Global Artifact Validation**: Added `artifacts.py` (`validate_artifact`, `write_artifact_manifest`) producing SHA-256 verified `artifact_manifest.json` records.

### New Framework Capabilities
- **Unified Engine Registry (`engine_registry.py`, `wa_engine_registry`)**: 25 registered entries (distinguishing 23 third-party engines from 2 Win-Arch internal analyzers) with 6-level health verification (`L1_DETECTED` → `L6_CROSS_VALIDATED`).
- **Unified Binary Address Space (`address_space.py`)**: Canonical VA ↔ RVA ↔ file offset normalization across PE32, PE32+, ELF32, ELF64, and Mach-O. Fixed `adapters/disasm.py` to resolve real ELF `e_entry` via `PT_LOAD` and Mach-O segment mappings instead of falling back to offset 0.
- **PE64 MSVC RTTI Recovery (`adapters/cpp_classes.py`)**: Added RVA-based x64 `RTTICompleteObjectLocator` (`signature == 1`), `ClassHierarchyDescriptor`, `BaseClassDescriptor`, and 64-bit VTable method recovery alongside PE32 RTTI. Returns `NOT_APPLICABLE` when binaries have no RTTI.
- **Real Cross-Validation Engine (`cross_validation/`)**: Structural (pefile ↔ LIEF ↔ DIE), address reconciliation, function RVA matching & range overlap detection (Ghidra ↔ Rizin ↔ ground truth), instruction disk-byte verification (Capstone), explicit disagreement reporting, and 7 structured cross-validation artifacts.
- **Unified Evidence SQLite Database (`evidence_db.py`, `wa_query_evidence`)**: Portable schema-versioned SQLite DB storing SHA-256-scoped runs, engine telemetry, sections, imports, exports, functions, classes, vtables, resources, artifacts, and discrepancies with paginated MCP queries.
- **Owned Ground-Truth Benchmark Suite (`benchmarks/`)**: MSVC x86 Release/Debug, MSVC x64 Release, MSVC PE32 Win32 GUI C++ with `.rc` Dialog/VersionInfo/StringTable + RTTI, and LLVM-MinGW Clang x64 fixtures with independent `.map` ground truth.
- **Supply Chain & Portable Deployment**: Added `engines.lock.json`, `requirements.lock`, lockfile verification in `scripts/install_all_engines.ps1 -VerifyOnly`, `.github/workflows/ci.yml`, `THIRD_PARTY_NOTICES.md`, and updated `build_exe.bat` to bundle Capstone, LIEF, and YARA-X into `winarch-mcp.exe`.

## [3.0.0] — 2026-12-02
- Expanded Win-Arch to 28 MCP tools and 22+ reverse engineering engines with initial autonomous orchestrator (`wa_auto_analyze`).

## [2.1.0] — 2026-12-01
- Added P-code + Z3 simplification, VMP unpacking/devirtualization adapters, and MSVC PE32 RTTI scanner.

## [2.0.0] — 2026-11-30
- Added Frida tracing, pe-sieve memory dumping, isolated Unicorn emulation worker, and Ghidra C export.
