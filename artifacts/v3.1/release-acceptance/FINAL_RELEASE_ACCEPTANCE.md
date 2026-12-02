# Win-Arch 3.1.0 — Final Release Acceptance Report

- **Release Decision**: **`WINDOWS_CORE_RELEASE_READY`**
- **Branch**: `feat/win-arch-3.1`
- **Final Source Commit**: `a3fa9e479d3496634321fa706229e7e9530371b5` | **Verified Build Commit**: `5b3c6c827ed16b34940c163d05cba900d8e358fa` (`parity=True`)
- **Executable SHA-256** (`dist-v3.1/winarch-mcp.exe`): `e3ce67d8525b610c8387659bf8b115436e8df71374eed54eb5fd32c3262e46cf`
- **Package ZIP SHA-256** (`WinArch-3.1.0-Windows-x64-Portable.zip`, `138.82 MB`): `ac0ab8eaf93b554aca27d52b8dde43efeb923af7d6c137c97b510a7667d86f0b`
- **Local Unit Tests**: **`112/112 PASS`** (`exit_code=0`, `0` skipped, `45.51s`)
- **Remote GitHub Actions CI**: Run ID `46881202343` @ `a3fa9e479d3496634321fa706229e7e9530371b5` -> **`success`** (https://github.com/tcandt/win-arch/actions/runs/46881202343)
- **Clean Windows Sandbox (Scenario A Offline)**: `Microsoft Windows 11 Enterprise` (build `26100`, `Networking=Disable`, `python=False`, `java=False`, `cl=False`) -> `17/17` Core operational + `deep` `551/551` + `export_c` `590/590` + Unicorn `0xd2d09372` + SQLite `602112` bytes
- **Clean Windows Sandbox (Scenario B Fresh Online Bootstrap)**: `Microsoft Windows 11 Enterprise` (build `26100`, `networking_enabled=True`, `host_tools_premapped=False`, `python=False`, `java=False`, `cl=False`) -> `install_portable_core.ps1` exit `0` (`63.45s`) + `-VerifyOnly` exit `0` + `30` MCP tools + `6/6` Core external engines callable + `5/5` smoke calls OK
- **IDE Live MCP Config**: Updated `mcp_config.json` -> `dist-v3.1\winarch-mcp.exe` (in-session status: `RESTART_REQUIRED`, candidate stdio `3.1.0` ready)

## 10 Mandatory Windows Core Acceptance Gates

| Gate | Status | Key Evidence |
| --- | --- | --- |
| `GATE_1_Source_Build_Provenance` | **VERIFIED** | `{"verified_build_commit": "5b3c6c827ed16b34940c163d05cba900d8e358fa", "head_commit": "a3fa9e479d3496634321fa706229e7e9530371b5", "exe_source_changes_since_build": 0}` |
| `GATE_2_Report_Consistency` | **VERIFIED** | `{"fq_audit_findings": 0, "fq10_split_verified": true}` |
| `GATE_3_Artifact_Integrity` | **VERIFIED** | `{"fqg_40": true, "rc_20": true, "pkg_24": true}` |
| `GATE_4_Full_Unit_Test_Suite` | **VERIFIED** | `{"local": "112/112 PASS (exit_code=0, 0 skipped)", "remote_ci": "Ran 47 tests in 13.989s -> OK (skipped=1) (windows-latest)"}` |
| `GATE_5_Native_Deep_Decompilation` | **VERIFIED** | `{"host_max": "26060/26060", "sandbox_pe64_deep": "551/551", "sandbox_pe32_export": "590/590"}` |
| `GATE_6_Portable_Core_17_Of_17` | **VERIFIED** | `{"host_core_operational": "17/17", "sandbox_offline_calls_ok": "22/22", "fresh_bootstrap_engines": "6/6"}` |
| `GATE_7_Clean_Windows_Environment` | **VERIFIED** | `{"os": "Microsoft Windows 11 Enterprise (26100)", "scenario_a_offline": true, "scenario_b_fresh_online_bootstrap": true, "python_vs_java": "all_absent"}` |
| `GATE_8_Remote_GitHub_Actions_CI` | **VERIFIED** | `{"run_id": 46881202343, "commit": "a3fa9e479d3496634321fa706229e7e9530371b5", "conclusion": "success"}` |
| `GATE_9_Distribution_Package_Integrity` | **VERIFIED** | `{"zip": "WinArch-3.1.0-Windows-x64-Portable.zip", "size_bytes": 145560569, "zip_sha256": "ac0ab8eaf93b554aca27d52b8dde43efeb923af7d6c137c97b510a7667d86f0b"}` |
| `GATE_10_MCP_Deployment_Verification` | **VERIFIED** | `{"candidate_version": "3.1.0", "tools": 30, "skills": 8, "mcp_config_updated": "C:\\Users\\TINH-NGUYEN\\Music\\mcp\\dist-v3.1\\winarch-mcp.exe", "ide_in_session_status": "RESTART_REQUIRED"}` |

## Optional Provider Limitations (Non-Blocking for Windows Core)
- RetDec v5.0 secondary decompiler: UNAVAILABLE on Windows without EOL OpenSSL 1.1 libcrypto-1_1-x64.dll (explicitly optional/non-blocking; Ghidra 12.2 is Primary Core Decompiler).
- Portable angr & Triton DBA: SOURCE_MODE_ONLY (.venv); excluded intentionally from frozen onefile EXE and optional for Windows Portable Core.
- Optional format/UI extras: MFC fixtures (VS MFC SDK absent), Mach-O & ARM64 cross-compilers (not provisioned on Windows x64), live x64dbg attach / GUI dnSpy spawn / VMP unpack sample (contract-verified).
- IDE Live MCP Config: C:\Users\TINH-NGUYEN\.gemini\antigravity\mcp_config.json has been backed up and updated to dist-v3.1\winarch-mcp.exe (v3.1.0) with dist\winarch-mcp.exe (v2.1.0) untouched; in-session IDE probe remains 2.1.0 (RESTART_REQUIRED) until IDE/MCP client reload.

## Acceptance Readiness Note
All 10 mandatory Windows Core gates (`GATE_1` through `GATE_10`) and Scenario A/B Windows Sandbox verification are **`VERIFIED` (`WINDOWS_CORE_RELEASE_READY`)**.
