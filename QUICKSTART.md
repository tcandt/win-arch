# Win-Arch 3.1.0 — Portable Windows x64 Quickstart

Win-Arch supports **two strictly separated installation profiles**:

1. **Portable Core Profile (Zero Python / No `.venv` / No Visual Studio required)** — for running `winarch-mcp.exe` (`17/17` Windows Portable Core MCP tools).
2. **Source Development Profile (Requires Python 3.11+ & `.venv`)** — for running unit tests, `angr` / `triton-library` source-mode engines, or rebuilding binaries.

---

## Package Contents (`WinArch-3.1.0-Windows-x64-Portable.zip`)
- **`winarch-mcp.exe`**: Standalone FastMCP unified server (bundles Python runtime, FastMCP, Capstone, LIEF, YARA-X, pefile, Z3, Frida bindings, SQLite Evidence DB, PE32/PE64 RTTI & Class Graph analyzer).
- **`tools/winarch-emulator.exe`**: Isolated non-CFG Unicorn CPU emulation worker (`wa_emulate_slice`).
- **`config.yaml`, `skills/` (8 workflow skills), `rules/` (`winarch_default.yar`)**.
- **`ENGINE_MANIFEST.json`, `engines.lock.json`, `requirements.lock`**.
- **`scripts/install_portable_core.ps1`**: Standalone pinned-version bootstrapper for Portable Core (does **not** require Python or `.venv`).
- **`LICENSE`, `THIRD_PARTY_NOTICES.md`, `README.md`, `QUICKSTART.md`, `SHA256SUMS.txt`**.

> **Portability Scope Note**: `winarch-mcp.exe` + `tools/winarch-emulator.exe` work offline immediately for bundled PE/ELF inspection, disassembly, YARA-X, RTTI, PE resources, SQLite Evidence DB, and Unicorn emulation. Third-party external Core tools (`jdk25`, `ghidra`, `diec`, `rizin`, `capa`, `floss`) are **not** redistributed inside the ZIP and are installed cleanly with pinned SHA-256 verification by `scripts\install_portable_core.ps1` (internet required unless pre-populated offline under `tools\`). Optional providers (`retdec`, `angr`, `triton-library`, `jadx`, `apktool`, `x64dbg`, `dnSpyEx`) are excluded from the Portable Core installer.

---

## Option A — Portable Core Installation (Clean Windows Host, Zero Python)

### 1. Verify Package Integrity
```powershell
Get-FileHash .\winarch-mcp.exe -Algorithm SHA256
# Or verify all entries in .\SHA256SUMS.txt
```

### 2. Bootstrap Pinned Core External Engines (Internet Required Once)
```powershell
# Installs pinned jdk25, Ghidra 12.2, DIE 3.21, Rizin 0.9.1, capa v10.0.0, FLOSS v3.2.0
# Verifies every archive + extracted binary SHA-256 and runs callable version/smoke checks:
powershell -ExecutionPolicy Bypass -File .\scripts\install_portable_core.ps1

# Re-verify hashes and callable probes at any time without re-downloading:
powershell -ExecutionPolicy Bypass -File .\scripts\install_portable_core.ps1 -VerifyOnly
```
No manual standalone DLL downloads or modifications to Windows system DLLs or global `PATH` are performed.

### 3. Smoke Check & Connect MCP Client (stdio)
```powershell
.\winarch-mcp.exe --version
.\winarch-mcp.exe check
```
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

---

## Option B — Source Development Installation (Requires Python 3.11+ & `.venv`)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -Suite SourceDev -UseLockfile
powershell -ExecutionPolicy Bypass -File .\scripts\install_all_engines.ps1 -VerifyOnly
```
