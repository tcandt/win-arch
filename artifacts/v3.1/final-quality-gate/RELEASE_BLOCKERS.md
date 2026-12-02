# Win-Arch 3.1 Final Quality Gate — Release Blockers & Scope

- **Release Decision**: `RELEASE_CANDIDATE`

1. Clean Windows VM / Sandbox verification: AVAILABLE_NOT_LAUNCHED on developer workstation (standalone execution verified from isolated Unicode temp directory with .venv stripped from PATH).
2. Remote GitHub Actions CI run: NOT_TESTED (branch feat/win-arch-3.1 not pushed without explicit user approval).
3. Optional RetDec v5.0 secondary decompiler: KEEP_RETDEC_AS_OPTIONAL_UNAVAILABLE_PROVIDER (missing EOL libcrypto-1_1-x64.dll; excluded from mandatory Windows Core).
4. Optional MFC & Mach-O/ARM64 live fixtures: MFC headers absent in VS Build Tools; Mach-O/ARM64 cross-linkers absent on Windows x64 host (excluded from Windows Core).
