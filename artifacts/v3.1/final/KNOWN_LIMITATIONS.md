# Known Limitations — Win-Arch 3.1.0

1. **RetDec Windows OpenSSL 1.1 Dependency**: `tools/retdec/bin/retdec-decompiler.exe` (Avast RetDec v5.0) links dynamically against `libcrypto-1_1-x64.dll` (OpenSSL 1.1, EOL) which is not bundled in the upstream release archive. Without OpenSSL 1.1 installed, RetDec exits `0xC0000135` (`STATUS_DLL_NOT_FOUND`) and Win-Arch accurately reports it as `UNAVAILABLE` (`missing_runtime_dll`).
2. **Portable EXE Scope**: `dist/winarch-mcp.exe` bundles Capstone, LIEF, YARA-X, Frida, Z3, and pefile, and delegates Unicorn to `tools/winarch-emulator.exe`. `angr` and `triton-library` are intentionally excluded from the onefile EXE and remain available in source mode (`.venv`).
3. **Clean Windows VM Not Separately Provisioned**: Portable EXE verification ran from an external working directory on the Windows 11 x64 development host, not on an isolated fresh Windows VM.
4. **GitHub Actions CI**: `.github/workflows/ci.yml` has been authored and validated locally, but has not yet executed on GitHub Actions because remote push awaits user authorization.
5. **Mach-O & ARM64 Live Fixtures**: PE32, PE64, ELF32, and ELF64 address mapping & disassembly were verified with real fixtures; Mach-O and ARM64 real compiled fixtures were not built on this Windows x64 host (left `NOT_TESTED` for live binary fixtures).
6. **Qiling on Python 3.14**: `qiling` remains skipped on Python 3.14 due to transitive `Pillow < 11` wheel incompatibility.
7. **Second-Pass Audit**: Final verification was performed as a structured second-pass self-audit of raw logs, hashes, and diffs rather than an independent human audit.
