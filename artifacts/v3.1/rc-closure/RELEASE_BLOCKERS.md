# Win-Arch 3.1 RC — Open Release Blockers & Scope Limitations

Generated from raw verification artifacts without fabrication or silent downgrades.

## 1. External Runtime Blocker — RetDec Windows OpenSSL 1.1 DLL (`UNAVAILABLE`)
- **Observation**: `tools/retdec/bin/retdec-decompiler.exe` (Avast RetDec v5.0 official Windows release) dynamically imports `libcrypto-1_1-x64.dll`, which is not bundled in the upstream archive and not installed on modern Windows hosts (OpenSSL 1.1 is EOL).
- **Exit Code**: Windows loader `0xC0000135` (`STATUS_DLL_NOT_FOUND`).
- **Win-Arch Handling**: Classified honestly as `UNAVAILABLE` (`error.code = missing_runtime_dll`). Never falsely marked `SUCCESS` or fabricated. Ghidra Headless serves as Primary Decompiler (`100%` coverage across all 4 core benchmarks).
- **Resolution Path**: Bundle a verified, signed OpenSSL 1.1-compatible RetDec Windows rebuild (or build RetDec against OpenSSL 3.x from source) if secondary decompiler cross-checking is required.

## 2. Clean-Machine / Unseen-Host Deployment Verification (`NOT_TESTED`)
- **Observation**: All Source Mode and Frozen Portable EXE (`dist-v3.1/winarch-mcp.exe`) tests ran on the developer Windows x64 workstation (where Visual Studio Build Tools, JDK, and `.venv` are present, even though the frozen EXE ran from an isolated Unicode temp directory without `.venv` on PATH).
- **Resolution Path**: Provision a clean Windows 10/11 VM without Python/VS installed, run `dist-v3.1/winarch-mcp.exe` + portable `tools/`, and record clean-machine verification logs before promoting `RELEASE_CANDIDATE` -> `RELEASED`.

## 3. Remote GitHub Actions CI Execution (`NOT_TESTED` — Awaiting Push Authorization)
- **Observation**: `.github/workflows/ci.yml` is committed on local branch `feat/win-arch-3.1`, but branch has not been pushed to remote or merged to `main` per directive.
- **Resolution Path**: Push `feat/win-arch-3.1` after user review and confirm green CI runs on `windows-latest`.

## 4. Non-Windows / Mobile Live Format Benchmarks (`NOT_TESTED`)
- **Android APK**: `jadx` and `apktool` are installed and callable, and MCP contract validation passed in Frozen Mode, but Android SDK build-tools (`aapt2`/`d8`/`apksigner`) are not installed on this host to compile an owned ground-truth APK fixture.
- **Mach-O / ARM64**: No macOS linker or ARM64 cross-linker toolchain is provisioned on this host.
- **Honest Scope**: Live compiled benchmarks are `VERIFIED` for PE32 (MSVC x86), PE64 (MSVC x64 + Clang/MinGW x64), `.NET` (EXE + DLL via `csc.exe` + ILSpy), and `ELF64` (freestanding x86-64 via `clang` + `ld.lld`).

## 5. Frozen Portable Distribution Profile Split (`WinArch Portable Core` vs `Full`)
- **`WinArch Portable Core` (`VERIFIED_OPERATIONAL`)**: Bundled frozen `winarch-mcp.exe` + isolated `tools/winarch-emulator.exe` (Unicorn) + external portable CLI engines (Ghidra, Rizin, capa, FLOSS, DIE, ILSpy, JADX, Apktool).
- **`WinArch Portable Full` (`SOURCE_MODE_ONLY` for `angr` & `triton`)**: `wa_symbolic_analyze` (`angr`) and `wa_triton_analyze` (`triton-library`) remain `.venv` Source Mode features and return structured `dependency_missing` cleanly in frozen mode.
- **Legacy File Lock Note**: `dist/winarch-mcp.exe` is currently locked by the active IDE MCP server process, so the 3.1 RC Closure frozen binary is staged at `dist-v3.1/winarch-mcp.exe`.
