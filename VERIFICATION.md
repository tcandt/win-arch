# Verification — WinArch-MCP 2.0.0

Verified on Windows 11 x64, Python 3.14.5, on 2026-11-30.

## 2.0.0 validation (2026-11-30)

- 26 source tests passed, including all 11 named MCP tools and four skill resources.
- Real Frida loader hooks recorded API calls on a test-owned Python fixture process.
- Real pe-sieve64 scanned a separate test-owned process; exit codes 1/2 correctly
  mean successful scan, whereas 0 is help/info. The original upstream return-code
  header is saved in workspace/tool-install-2.0.0.
- Unicorn executed generated x86 and x64 PE instruction fixtures, verified register
  results, data-buffer read-back and finite-loop step limits. It never natively
  loaded the test PE files.
- The updated Ghidra export Java script compiled and exported the EXE loader function
  004023B0 in a real Headless smoke test, using portable JDK 25.
- The original protected core hash is rejected before any Headless launch.
- The guest PowerShell launcher and installer parse successfully; .wsb XML parses
  with Networking Disable and explicit read-only input mappings.
- Source capture worker self-test passed. The target capture itself is reserved for
  the user-triggered Windows Sandbox run; it has not been run on the host.
- Main environment and separate Frida CLI environment pass pip check. Qiling is
  skipped due to its Pillow dependency incompatibility with Python 3.14. Frida CLI
  uses a separate environment because its websockets <14 requirement conflicts
  with FastMCP's >=15 requirement; the adapter uses the Frida library directly.

See workspace/v2-validation for logs, and workspace/360Auto-reconstructed for
exports produced through the rebuilt executable. Final build/protocol results
are recorded in workspace/v2-validation/REPORT.md.

- A real packaged-mode probe exposed Unicorn JIT incompatibility with the CFG
  PyInstaller bootloader (exit 0xC0000409). The emulator now uses its own worker;
  only that owned worker's GuardCF header is configured for JIT compatibility.
  The main server retains CFG. Build records retain before/after worker hashes.
  This is subprocess fault containment, not an OS sandbox.

## Original 1.0.0 verification history

- Clean `.venv` created and dependencies installed through `start.bat check`.
- `winarch --version` reports version, author placeholder, email placeholder and MIT license.
- 16 source tests passed, including portable Java selection and environment isolation,
  x32/x64 routing, extraction output isolation, external Python in frozen mode,
  the Headless command/report contract, and core/protocol coverage.
- 5 protocol tests passed again with `WINARCH_TEST_COMMAND` selecting the built executable.
  In this run, the stdio and SSE server tests exercised `dist/winarch-mcp.exe`; the other
  protocol tests continued exercising source APIs and local upstream MCP fixtures.
- `build_exe.bat` produced `dist/winarch-mcp.exe`, approximately 29.7 MiB.
- Frozen `--version` and `check` passed from a different working directory.
- Frozen paths resolve external tools beside the executable; dependency metadata is present.
- The bundled archive includes `WinArchQuery.java` and excludes the external `tools/` folder.
- `start.bat check` stdout parses as a single JSON object.
- JSON configuration examples parse successfully.
- `pip check` reports no broken dependencies.

## Scope

PE parsing was exercised on a real Windows Python executable. HTTP/SSE bridge tests use
local MCP fixtures with the configured tool contracts.

Ghidra 12.2, Temurin 21 and Temurin 25, x64dbg snapshot 2026.05.27 and debugger MCP
plugins v1.9 are now installed. Ghidra 12.2 declares Java 25 as its minimum;
the adapter supplies portable JDK 25 to its child process without changing global Java.
Official release ZIPs matched published SHA-256 digests. Both plugin PE architectures
were checked. Config and skills match the copies in dist. The existing dist/tools
junction points to the project's tools directory.

Real Ghidra Headless runs through the built MCP executable compiled and ran
WinArchQuery.java on byte-identical copies of 360Auto.exe and 360AutoExt.dll.
Functions, strings, selected pseudocode and LoadLibraryW references were collected.
The protected 360Auto.dll was excluded from Ghidra analysis.

A real authenticated x32dbg plugin session at 127.0.0.1:9095 returned
isDebugging=false / NO_TARGET through both source and frozen bridges. It was then
closed. x64dbg's plugin is installed and configured on port 9094 but its runtime
was not separately probed. No 360Auto target executable or DLL was executed.

Detect It Easy was exercised for all three target PE files. ILSpy, dnSpyEx and
pyinstxtractor paths exist; their full runtime behavior is outside this integration
verification. Optional ASAR is still absent.

Raw installation/probe records: workspace/tool-install-2026-11-30.
Architecture report and unchanged-input hashes: workspace/360Auto-analysis-2026-11-30.
Previous stdio server processes were stopped to replace the locked executable;
clients using those old processes need to reconnect.

## Reproduce

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\build_exe.bat
$env:WINARCH_TEST_COMMAND = '["C:\\path\\to\\winarch-mcp\\dist\\winarch-mcp.exe","serve"]'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_protocol.py -v
Remove-Item Env:\WINARCH_TEST_COMMAND
```
