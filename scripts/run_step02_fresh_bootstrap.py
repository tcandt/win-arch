"""STEP 02 Scenario B: Fresh Online Bootstrap inside Clean Windows Sandbox (ONLY ZIP + owned fixtures, NO pre-mapped tools/)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "artifacts" / "v3.1" / "release-acceptance"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PKG_ZIP = ROOT / "dist-v3.1" / "WinArch-3.1.0-Windows-x64-Portable.zip"

FRESH_PS1 = r'''$ErrorActionPreference = 'Continue'
$outDir = 'C:\WinArchOut'
$rawLog = Join-Path $outDir 'PORTABLE_INSTALLER_RAW.log'
$doneFlag = Join-Path $outDir 'FRESH_BOOTSTRAP_DONE.flag'

function Log([string]$Msg) {
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Msg"
    $line | Out-File -FilePath $rawLog -Append -Encoding utf8
}

try {
    "WinArch 3.1.0 — Fresh Online Bootstrap Sandbox Log (Scenario B)" | Out-File -FilePath $rawLog -Encoding utf8

    # 1. Guest clean-OS probe (zero Python, zero Java global, zero VS, zero pre-installed tools)
    $osInfo = Get-CimInstance Win32_OperatingSystem
    $hasPy = $null -ne (Get-Command python.exe -ErrorAction SilentlyContinue)
    $hasPyL = $null -ne (Get-Command py.exe -ErrorAction SilentlyContinue)
    $hasJava = $null -ne (Get-Command java.exe -ErrorAction SilentlyContinue)
    $hasCl = $null -ne (Get-Command cl.exe -ErrorAction SilentlyContinue)
    $vsDir = Test-Path "${env:ProgramFiles}\Microsoft Visual Studio"
    $venvPath = ($env:PATH -match '\.venv')

    $zipPath = 'C:\WinArchZip\WinArch-3.1.0-Windows-x64-Portable.zip'
    $zipSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Log "Guest OS: $($osInfo.Caption) build=$($osInfo.BuildNumber) python=$hasPy java=$hasJava cl=$hasCl vs=$vsDir"
    Log "Extracting $zipPath (sha256=$zipSha)..."

    $guestRoot = 'C:\FreshWinArch'
    if (Test-Path $guestRoot) { Remove-Item $guestRoot -Recurse -Force }
    Expand-Archive -LiteralPath $zipPath -DestinationPath $guestRoot -Force
    $pkg = Join-Path $guestRoot 'WinArch-3.1.0-Windows-x64-Portable'

    # Record tools present before running installer (confirm NO pre-populated tools from host)
    $preTools = @(Get-ChildItem (Join-Path $pkg 'tools') | Select-Object -ExpandProperty Name)
    Log "Pre-bootstrap tools folder entries: $($preTools -join ', ')"

    # 2. Run the EXACT QUICKSTART command: scripts\install_portable_core.ps1
    Log "Running scripts\install_portable_core.ps1 (fresh online pinned bootstrap)..."
    $t0 = [System.Diagnostics.Stopwatch]::StartNew()
    $instScript = Join-Path $pkg 'scripts\install_portable_core.ps1'
    $instReport = Join-Path $outDir 'PORTABLE_INSTALLER_TEST_REPORT.json'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $instScript -ReportPath $instReport 2>&1 |
        Tee-Object -FilePath $rawLog -Append | Out-Null
    $instRc = $LASTEXITCODE
    $t0.Stop()
    Log "Installer finished: exit_code=$instRc duration=$([math]::Round($t0.Elapsed.TotalSeconds, 2))s"

    # Re-run -VerifyOnly independently
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $instScript -VerifyOnly 2>&1 |
        Out-File -FilePath $rawLog -Append -Encoding utf8
    $verRc = $LASTEXITCODE
    Log "VerifyOnly finished: exit_code=$verRc"

    $postTools = @(Get-ChildItem (Join-Path $pkg 'tools') | Select-Object -ExpandProperty Name)
    $exePath = Join-Path $pkg 'winarch-mcp.exe'
    $verText = (& $exePath --version 2>&1 | Out-String).Trim()
    $chkJson = (& $exePath check 2>&1 | Out-String)
    $chkRc = $LASTEXITCODE
    Log "winarch-mcp.exe check rc=$chkRc"

    $envObj = [ordered]@{
        checked_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        scenario = 'Scenario_B_Fresh_Online_Bootstrap'
        os_caption = $osInfo.Caption
        os_version = $osInfo.Version
        os_build = $osInfo.BuildNumber
        architecture = $osInfo.OSArchitecture
        user_name = $env:USERNAME
        networking_enabled = $true
        host_tools_premapped = $false
        python_available_in_guest = $hasPy
        py_launcher_available_in_guest = $hasPyL
        global_java_available_in_guest = $hasJava
        visual_studio_cl_available_in_guest = $hasCl
        visual_studio_program_files_present = $vsDir
        venv_in_path = $venvPath
        zip_sha256 = $zipSha
        pre_bootstrap_tools = $preTools
        post_bootstrap_tools = $postTools
        installer_exit_code = $instRc
        verify_only_exit_code = $verRc
        installer_duration_seconds = [math]::Round($t0.Elapsed.TotalSeconds, 2)
        winarch_version_output = $verText
        winarch_check_exit_code = $chkRc
    }
    $envObj | ConvertTo-Json -Depth 6 | Out-File -FilePath (Join-Path $outDir 'FRESH_BOOTSTRAP_ENVIRONMENT.json') -Encoding utf8

    if ($instRc -ne 0 -or $verRc -ne 0) {
        throw "Installer failed in fresh Sandbox guest (instRc=$instRc, verRc=$verRc)"
    }

    # 3. Run real MCP server stdio checks using the freshly installed Core engines
    Log "Starting fresh MCP server stdio session..."
    [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exePath
    $psi.Arguments = 'serve --transport stdio'
    $psi.WorkingDirectory = $pkg
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $false
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    function Call-Mcp([string]$Method, [hashtable]$Params, [int]$Id) {
        $req = ([ordered]@{ jsonrpc = '2.0'; id = $Id; method = $Method; params = $Params } | ConvertTo-Json -Depth 12 -Compress)
        $proc.StandardInput.WriteLine($req)
        $proc.StandardInput.Flush()
        while ($true) {
            $ln = $proc.StandardOutput.ReadLine()
            if ($null -eq $ln) { throw "MCP stdout closed on id=$Id" }
            if (-not $ln.Trim()) { continue }
            $obj = $ln | ConvertFrom-Json
            if ($obj.id -eq $Id) { return $obj }
        }
    }

    $init = Call-Mcp 'initialize' @{ protocolVersion = '2025-11-25'; capabilities = @{}; clientInfo = @{ name = 'fresh-bootstrap'; version = '1' } } 1
    $proc.StandardInput.WriteLine('{"jsonrpc":"2.0","method":"notifications/initialized"}')
    $proc.StandardInput.Flush()
    $listed = Call-Mcp 'tools/list' @{} 2
    $toolsCount = @($listed.result.tools).Count

    $x86 = 'C:\WinArchFixtures\native_core_msvc_x86_release.exe'
    $x64 = 'C:\WinArchFixtures\native_core_msvc_x64_release.exe'

    $tests = @(
        @{ id = 10; tool = 'wa_get_server_info'; mode = 'info'; args = @{} },
        @{ id = 11; tool = 'wa_auto_analyze'; mode = 'fast_x86'; args = @{ target = $x86; depth = 'fast' } },
        @{ id = 12; tool = 'wa_auto_analyze'; mode = 'deep_x64'; args = @{ target = $x64; depth = 'deep' } },
        @{ id = 13; tool = 'wa_query_evidence'; mode = 'sqlite_runs'; args = @{ entity = 'runs'; limit = 10 } },
        @{ id = 14; tool = 'wa_query_evidence'; mode = 'sqlite_functions'; args = @{ entity = 'functions'; limit = 10 } },
        @{ id = 15; tool = 'wa_retdec_decompile'; mode = 'optional_missing'; args = @{ target = $x86 } },
        @{ id = 16; tool = 'wa_symbolic_analyze'; mode = 'source_only'; args = @{ target = $x86; mode = 'info' } }
    )
    $matrixRows = @()
    foreach ($t in $tests) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Call-Mcp 'tools/call' @{ name = $t.tool; arguments = $t.args } ([int]$t.id)
        $sw.Stop()
        $sc = $r.result.structuredContent
        $errCode = if ($sc.error -and $sc.error.code) { $sc.error.code } else { $null }
        Log "MCP [$($t.id)] $($t.tool) ($($t.mode)): ok=$($sc.ok) err=$errCode ($([math]::Round($sw.Elapsed.TotalSeconds, 2))s)"
        $matrixRows += [ordered]@{
            id = $t.id
            tool = $t.tool
            mode = $t.mode
            duration_seconds = [math]::Round($sw.Elapsed.TotalSeconds, 3)
            mcp_is_error = [bool]$r.result.isError
            ok = $sc.ok
            error_code = $errCode
            status = $sc.status
        }
        if ($t.mode -eq 'deep_x64') {
            $sc | ConvertTo-Json -Depth 12 | Out-File -FilePath (Join-Path $outDir 'FRESH_BOOTSTRAP_DEEP_ANALYSIS.json') -Encoding utf8
        }
    }

    $proc.StandardInput.Close()
    [void]$proc.WaitForExit(15000)

    $evDb = Join-Path $pkg 'workspace\evidence.sqlite'
    $matDoc = [ordered]@{
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        tools_listed_count = $toolsCount
        sqlite_evidence_db_exists = (Test-Path $evDb)
        sqlite_evidence_db_bytes = $(if (Test-Path $evDb) { (Get-Item $evDb).Length } else { 0 })
        calls = $matrixRows
    }
    $matDoc | ConvertTo-Json -Depth 8 | Out-File -FilePath (Join-Path $outDir 'FRESH_BOOTSTRAP_ENGINE_MATRIX.json') -Encoding utf8
    Log "Scenario B Fresh Online Bootstrap COMPLETED cleanly!"
} catch {
    Log "FRESH BOOTSTRAP ERROR: $($_.Exception.ToString())"
    @{ error = $_.Exception.ToString() } | ConvertTo-Json | Out-File -FilePath (Join-Path $outDir 'FRESH_BOOTSTRAP_ERROR.json') -Encoding utf8
} finally {
    Get-Date -Format 'o' | Out-File -FilePath $doneFlag -Encoding utf8
}
'''


def main() -> None:
    for exe_name in ("WindowsSandboxClient.exe", "WindowsSandbox.exe", "WindowsSandboxRemoteSession.exe", "WindowsSandboxServer.exe"):
        subprocess.run(["taskkill", "/F", "/IM", exe_name], capture_output=True)
    for _ in range(15):
        chk = subprocess.run(["powershell", "-NoProfile", "-Command", "@(Get-Process WindowsSandbox* -ErrorAction SilentlyContinue).Count"], capture_output=True, text=True)
        if chk.stdout.strip() == "0":
            break
        time.sleep(2)

    stage = Path(tempfile.mkdtemp(prefix="WinArchFreshBootstrap_"))
    zip_dir = stage / "zip"
    fix_dir = stage / "fixtures"
    out_dir = stage / "out"
    zip_dir.mkdir(parents=True)
    fix_dir.mkdir(parents=True)
    out_dir.mkdir(parents=True)

    shutil.copy2(PKG_ZIP, zip_dir / PKG_ZIP.name)
    for fname in ("native_core_msvc_x86_release.exe", "native_core_msvc_x64_release.exe"):
        shutil.copy2(ROOT / "benchmarks" / "bin" / fname, fix_dir / fname)
    (fix_dir / "fresh_bootstrap.ps1").write_text(FRESH_PS1, encoding="utf-8-sig")

    wsb_path = stage / "fresh_bootstrap.wsb"
    wsb_xml = f"""<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Default</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{zip_dir}</HostFolder>
      <SandboxFolder>C:\\WinArchZip</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{fix_dir}</HostFolder>
      <SandboxFolder>C:\\WinArchFixtures</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{out_dir}</HostFolder>
      <SandboxFolder>C:\\WinArchOut</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\WinArchFixtures\\fresh_bootstrap.ps1</Command>
  </LogonCommand>
</Configuration>
"""
    wsb_path.write_text(wsb_xml, encoding="utf-8")
    print(f"Scenario B Staging ready (ONLY ZIP + fixtures, ZERO tools/): {stage}", flush=True)
    proc = subprocess.Popen(["C:\\Windows\\system32\\WindowsSandbox.exe", str(wsb_path)])

    done_flag = out_dir / "FRESH_BOOTSTRAP_DONE.flag"
    log_path = out_dir / "PORTABLE_INSTALLER_RAW.log"
    seen = 0
    t0 = time.monotonic()
    deadline = t0 + 1200  # up to 20m for online download of Ghidra (~450MB) + JDK25 (~140MB) + Rizin + DIE + capa + FLOSS + Deep Run
    while time.monotonic() < deadline:
        if log_path.is_file():
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if len(lines) > seen:
                for ln in lines[seen:]:
                    print("  [FRESH]", ln, flush=True)
                seen = len(lines)
        if done_flag.is_file():
            break
        time.sleep(4)

    for exe_name in ("WindowsSandboxClient.exe", "WindowsSandbox.exe", "WindowsSandboxRemoteSession.exe", "WindowsSandboxServer.exe"):
        subprocess.run(["taskkill", "/F", "/IM", exe_name], capture_output=True)

    copied = []
    for p in out_dir.iterdir():
        if p.is_file() and p.name != "FRESH_BOOTSTRAP_DONE.flag":
            shutil.copy2(p, OUT_DIR / p.name)
            copied.append(p.name)

    print(f"Scenario B finished in {round(time.monotonic() - t0, 2)}s! Copied: {copied}", flush=True)


if __name__ == "__main__":
    main()
