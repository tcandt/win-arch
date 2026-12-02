# Win-Arch 3.1.0 — Portable Windows x64 Quickstart

## Package Contents (`WinArch-3.1.0-Windows-x64-Portable.zip`)
- **`winarch-mcp.exe`**: Standalone FastMCP unified server (`Capstone`, `LIEF`, `YARA-X`, `pefile`, `Z3`, `Frida`, `SQLite` Evidence DB, and `PE32`/`PE64` RTTI/Class Graph analyzers bundled).
- **`tools/winarch-emulator.exe`**: Isolated non-CFG JIT worker wrapping `Unicorn` (`wa_emulate_slice`).
- **`config.yaml`, `skills/` (8 workflow skills), `rules/` (`winarch_default.yar`)**.
- **`ENGINE_MANIFEST.json`, `engines.lock.json`, `requirements.lock`**: Reproducible engine & Python dependency inventory.
- **`scripts/install_all_engines.ps1`, `scripts/install_analysis_tools.ps1`**: Pinned-version external engine installers with SHA-256 verification.
- **`LICENSE`, `THIRD_PARTY_NOTICES.md`, `README.md`, `QUICKSTART.md`, `SHA256SUMS.txt`**.

> **Important Portability Scope Note**: `winarch-mcp.exe` + `winarch-emulator.exe` run immediately for bundled inspection (`wa_inspect_pe`, `wa_inspect_binary`, `wa_yara_scan`, `wa_extract_resources`, `wa_disassemble`, `wa_analyze_cpp_classes`, `wa_emulate_slice`, `wa_query_evidence`, `wa_engine_registry`, `wa_get_server_info`). Third-party external CLI providers (`Ghidra`, `JDK 25`, `Rizin`, `Detect It Easy`, `FLARE capa`, `FLARE FLOSS`, `ILSpy`, `JADX`, `Apktool`, `x64dbg`) are **not redistributed** inside the core zip and must either be installed via `scripts\install_all_engines.ps1` (internet required) or placed offline under `tools\` beside `winarch-mcp.exe`.

---

## 1. Verify Package Checksums
```powershell
Get-FileHash .\winarch-mcp.exe -Algorithm SHA256
# Or verify every file listed in SHA256SUMS.txt before execution.
```

## 2. Install Pinned External Core Engines (Internet Required Unless Pre-Populated `tools/` Offline)
```powershell
# Recommended: pinned install + SHA-256 verification from engines.lock.json
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -Suite All -UseLockfile
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -VerifyOnly
```
No manual standalone DLL downloads or modifications to Windows system DLLs are needed for WinArch Portable Core (`17/17` core MCP tools). Optional RetDec v5.0 remains `UNAVAILABLE` unless the user independently supplies a compatible OpenSSL 1.1 build (`libcrypto-1_1-x64.dll`).

## 3. Smoke Check & MCP Server Startup
```powershell
.\winarch-mcp.exe --version
.\winarch-mcp.exe check
```
Configure your MCP client (stdio):
```json
{
  "mcpServers": {
    "winarch-mcp": {
      "command": "C:\\path\\to\\WinArch-3.1.0-Windows-x64-Portable\\winarch-mcp.exe",
      "args": ["serve", "--transport", "stdio"]
    }
  }
}
```
