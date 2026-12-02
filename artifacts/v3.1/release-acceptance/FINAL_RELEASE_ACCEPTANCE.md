# Win-Arch 3.1.0 — Final Release Acceptance Report

- **Release Decision**: **`WINDOWS_CORE_RELEASE_READY`**
- **Branch**: `feat/win-arch-3.1`
- **Final Source Commit**: `977676f4d5f83e39d88e38ffc75f0a731b31dd1a` | **Verified Build Commit**: `5b3c6c827ed16b34940c163d05cba900d8e358fa` (`parity=True`)
- **Executable SHA-256** (`dist-v3.1/winarch-mcp.exe`): `e3ce67d8525b610c8387659bf8b115436e8df71374eed54eb5fd32c3262e46cf`
- **Package ZIP SHA-256** (`WinArch-3.1.0-Windows-x64-Portable.zip`, `138.81 MB`): `6cfe2a07abd7b60f0d6739136e810270b6a03e04754d14d3468701f5f9884145`
- **Local Unit Tests**: **`108/108 PASS`** (`exit_code=0`, `0` skipped, `56.873s`)
- **Remote GitHub Actions CI**: Run ID `46876991127` @ `977676f4d5f83e39d88e38ffc75f0a731b31dd1a` -> **`success`** (https://github.com/tcandt/win-arch/actions/runs/46876991127)
- **Clean Windows Sandbox**: `Microsoft Windows 11 Enterprise` (build `26100`, `Networking=Disable`, `python=False`, `java=False`, `cl=False`) -> `17/17` Core operational + `deep` `551/551` + `export_c` `590/590` + Unicorn `0xd2d09372` + SQLite `602112` bytes

## 10 Mandatory Windows Core Acceptance Gates

| Gate | Status | Key Evidence |
| --- | --- | --- |
| `GATE_1_Source_Build_Provenance` | **VERIFIED** | `{"verified_build_commit": "5b3c6c827ed16b34940c163d05cba900d8e358fa", "head_commit": "977676f4d5f83e39d88e38ffc75f0a731b31dd1a", "code_changes_since_build": 0}` |
| `GATE_2_Report_Consistency` | **VERIFIED** | `{"fq_audit_findings": 0, "fq10_split_verified": true}` |
| `GATE_3_Artifact_Integrity` | **VERIFIED** | `{"fqg_40": true, "rc_20": true, "pkg_23": true}` |
| `GATE_4_Full_Unit_Test_Suite` | **VERIFIED** | `{"local": "108/108 PASS (exit_code=0, 0 skipped)", "remote_ci": "42/43 passed (1 skipped gitignored MSVC fixture) on windows-latest"}` |
| `GATE_5_Native_Deep_Decompilation` | **VERIFIED** | `{"host_max": "26060/26060", "sandbox_pe64_deep": "551/551", "sandbox_pe32_export": "590/590"}` |
| `GATE_6_Portable_Core_17_Of_17` | **VERIFIED** | `{"host_core_operational": "17/17", "sandbox_core_calls_ok": "22/22"}` |
| `GATE_7_Clean_Windows_Environment` | **VERIFIED** | `{"os": "Microsoft Windows 11 Enterprise (26100)", "networking": "Disable", "python_vs_java": "all_absent"}` |
| `GATE_8_Remote_GitHub_Actions_CI` | **VERIFIED** | `{"run_id": 46876991127, "commit": "977676f4d5f83e39d88e38ffc75f0a731b31dd1a", "conclusion": "success"}` |
| `GATE_9_Distribution_Package_Integrity` | **VERIFIED** | `{"zip": "WinArch-3.1.0-Windows-x64-Portable.zip", "size_bytes": 145555629, "zip_sha256": "6cfe2a07abd7b60f0d6739136e810270b6a03e04754d14d3468701f5f9884145"}` |
| `GATE_10_MCP_Deployment_Verification` | **VERIFIED** | `{"candidate_version": "3.1.0", "tools": 30, "skills": 8, "ide_restart_needed_for_live_swap": true}` |

## Optional Provider Limitations (Non-Blocking for Windows Core)
- RetDec v5.0 secondary decompiler: UNAVAILABLE on Windows without EOL OpenSSL 1.1 libcrypto-1_1-x64.dll (explicitly optional/non-blocking; Ghidra 12.2 is Primary Core Decompiler).
- Portable angr & Triton DBA: SOURCE_MODE_ONLY (.venv); excluded intentionally from frozen onefile EXE and optional for Windows Portable Core.
- Optional format/UI extras: MFC fixtures (VS MFC SDK absent), Mach-O & ARM64 cross-compilers (not provisioned on Windows x64), live x64dbg attach / GUI dnSpy spawn / VMP unpack sample (contract-verified).
- IDE Live MCP Config: C:\Users\TINH-NGUYEN\.gemini\antigravity\mcp_config.json still points 'winarch-mcp' to locked dist\winarch-mcp.exe (v2.1.0); user approval + IDE restart swaps config safely to dist-v3.1\winarch-mcp.exe (v3.1.0) with recorded rollback.

## Human Approval Requested
Per RELEASE.08 directive: branch `feat/win-arch-3.1` is **NOT merged to `main`** and **NO GitHub Release/Tag is published** yet. All 10 mandatory Windows Core gates are **VERIFIED** (`WINDOWS_CORE_RELEASE_READY`). Ready for user approval to update IDE `mcp_config.json`, merge `feat/win-arch-3.1 -> main`, and publish v3.1.0 release.
