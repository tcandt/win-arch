# Win-Arch 3.1.0 — Release Decision, Optional Limitations & Deployment Actions

- **Release Decision**: **`WINDOWS_CORE_RELEASE_READY`** (`10/10` mandatory Windows Core gates `VERIFIED`)

## Optional Provider Limitations (Non-Blocking for Windows Core)
1. RetDec v5.0 secondary decompiler: UNAVAILABLE on Windows without EOL OpenSSL 1.1 libcrypto-1_1-x64.dll (explicitly optional/non-blocking; Ghidra 12.2 is Primary Core Decompiler).
2. Portable angr & Triton DBA: SOURCE_MODE_ONLY (.venv); excluded intentionally from frozen onefile EXE and optional for Windows Portable Core.
3. Optional format/UI extras: MFC fixtures (VS MFC SDK absent), Mach-O & ARM64 cross-compilers (not provisioned on Windows x64), live x64dbg attach / GUI dnSpy spawn / VMP unpack sample (contract-verified).
4. IDE Live MCP Config: C:\Users\TINH-NGUYEN\.gemini\antigravity\mcp_config.json has been backed up and updated to dist-v3.1\winarch-mcp.exe (v3.1.0) with dist\winarch-mcp.exe (v2.1.0) untouched; in-session IDE probe remains 2.1.0 (RESTART_REQUIRED) until IDE/MCP client reload.
