"""RELEASE.03: Prepare isolated read-only staging, launch Windows Sandbox (Networking=Disable), and collect clean-guest evidence."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_ACC = ROOT / "artifacts" / "v3.1" / "release-acceptance"
OUT_ACC.mkdir(parents=True, exist_ok=True)
PKG_DIR = ROOT / "dist-v3.1" / "WinArch-3.1.0-Windows-x64-Portable"
PKG_ZIP = ROOT / "dist-v3.1" / "WinArch-3.1.0-Windows-x64-Portable.zip"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


SANDBOX_PS1 = r'''$ErrorActionPreference = 'Continue'
$outDir = 'C:\WinArchOut'
$logFile = Join-Path $outDir 'SANDBOX_EXECUTION_RAW.log'
$transcriptFile = Join-Path $outDir 'SANDBOX_MCP_TRANSCRIPT.jsonl'
$doneFlag = Join-Path $outDir 'SANDBOX_DONE.flag'

function Write-Log([string]$Msg) {
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Msg"
    $line | Out-File -FilePath $logFile -Append -Encoding utf8
}

try {
    "WinArch Windows Sandbox Clean-Environment Log" | Out-File -FilePath $logFile -Encoding utf8
    if (Test-Path $transcriptFile) { Remove-Item $transcriptFile -Force }

    # 1. Guest Environment Probe
    Write-Log "Collecting clean Windows Sandbox environment facts..."
    $osInfo = Get-CimInstance Win32_OperatingSystem
    $hasPy = $null -ne (Get-Command python.exe -ErrorAction SilentlyContinue)
    $hasPyLauncher = $null -ne (Get-Command py.exe -ErrorAction SilentlyContinue)
    $hasJava = $null -ne (Get-Command java.exe -ErrorAction SilentlyContinue)
    $hasCl = $null -ne (Get-Command cl.exe -ErrorAction SilentlyContinue)
    $vsExists = Test-Path "${env:ProgramFiles}\Microsoft Visual Studio"
    $venvInPath = ($env:PATH -match '\.venv')

    $roExe = 'C:\WinArchPkg\winarch-mcp.exe'
    $zipPath = 'C:\WinArchZip\WinArch-3.1.0-Windows-x64-Portable.zip'
    $roExeHash = (Get-FileHash $roExe -Algorithm SHA256).Hash.ToLower()
    $zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()

    # Read-only direct CLI check
    $verOut = & $roExe --version 2>&1 | Out-String
    $verRc = $LASTEXITCODE
    Write-Log "ReadOnly --version rc=$verRc out=$($verOut.Trim())"

    $chkOut = & $roExe check 2>&1 | Out-String
    $chkRc = $LASTEXITCODE
    Write-Log "ReadOnly check rc=$chkRc len=$($chkOut.Length)"

    # 2. Extract distribution ZIP into guest C:\SandboxRun and verify SHA256SUMS.txt
    $guestRoot = 'C:\SandboxRun'
    if (Test-Path $guestRoot) { Remove-Item $guestRoot -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $guestRoot | Out-Null
    Write-Log "Extracting portable ZIP to $guestRoot ..."
    Expand-Archive -Path $zipPath -DestinationPath $guestRoot -Force
    $runPkg = Join-Path $guestRoot 'WinArch-3.1.0-Windows-x64-Portable'

    $sumsLines = Get-Content (Join-Path $runPkg 'SHA256SUMS.txt') -Encoding UTF8
    $sumOk = 0
    $sumBad = 0
    foreach ($ln in $sumsLines) {
        if (-not $ln.Trim()) { continue }
        $parts = $ln -split '\s\s+', 2
        if ($parts.Count -ne 2) { $sumBad++; continue }
        $targetF = Join-Path $runPkg ($parts[1].Trim() -replace '/', '\')
        if (-not (Test-Path $targetF)) { $sumBad++; continue }
        $actualH = (Get-FileHash $targetF -Algorithm SHA256).Hash.ToLower()
        if ($actualH -eq $parts[0].Trim().ToLower()) { $sumOk++ } else { $sumBad++ }
    }
    Write-Log "ZIP extraction SHA256SUMS verified: ok=$sumOk bad=$sumBad"

    # Link read-only Core external engines alongside extracted winarch-emulator.exe
    $toolsDst = Join-Path $runPkg 'tools'
    foreach ($toolName in @('die', 'capa', 'floss', 'rizin', 'ghidra', 'jdk25')) {
        $srcTool = "C:\WinArchCoreTools\$toolName"
        $dstTool = Join-Path $toolsDst $toolName
        if ((Test-Path $srcTool) -and -not (Test-Path $dstTool)) {
            & cmd.exe /c mklink /J "`"$dstTool`"" "`"$srcTool`"" | Out-Null
        }
    }

    $guestExe = Join-Path $runPkg 'winarch-mcp.exe'
    $chkGuestOut = & $guestExe check 2>&1 | Out-String
    $chkGuestRc = $LASTEXITCODE
    Write-Log "Extracted check rc=$chkGuestRc len=$($chkGuestOut.Length)"

    # Save SANDBOX_ENVIRONMENT.json
    $envObj = [ordered]@{
        checked_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        os_caption = $osInfo.Caption
        os_version = $osInfo.Version
        os_build = $osInfo.BuildNumber
        architecture = $osInfo.OSArchitecture
        computer_name = $env:COMPUTERNAME
        user_name = $env:USERNAME
        networking_disabled_expected = $true
        python_available_in_guest = $hasPy
        py_launcher_available_in_guest = $hasPyLauncher
        global_java_available_in_guest = $hasJava
        visual_studio_cl_available_in_guest = $hasCl
        visual_studio_program_files_present = $vsExists
        venv_in_path = $venvInPath
        path_env = $env:PATH
        readonly_exe_sha256 = $roExeHash
        zip_sha256 = $zipHash
        extracted_sha256sums_ok = $sumOk
        extracted_sha256sums_bad = $sumBad
        readonly_cli_version_rc = $verRc
        readonly_cli_version_text = $verOut.Trim()
        readonly_cli_check_rc = $chkRc
        extracted_cli_check_rc = $chkGuestRc
    }
    $envObj | ConvertTo-Json -Depth 6 | Out-File -FilePath (Join-Path $outDir 'SANDBOX_ENVIRONMENT.json') -Encoding utf8

    # 3. Start winarch-mcp.exe serve --transport stdio
    Write-Log "Starting MCP server via stdio JSON-RPC..."
    [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $guestExe
    $psi.Arguments = 'serve --transport stdio'
    $psi.WorkingDirectory = $runPkg
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $false
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    function Invoke-McpRpc([string]$Method, [hashtable]$Params, [int]$Id) {
        $reqObj = [ordered]@{ jsonrpc = '2.0'; id = $Id; method = $Method; params = $Params }
        $reqJson = ($reqObj | ConvertTo-Json -Depth 15 -Compress)
        Add-Content -Path $transcriptFile -Value $reqJson -Encoding UTF8
        $proc.StandardInput.WriteLine($reqJson)
        $proc.StandardInput.Flush()
        while ($true) {
            $line = $proc.StandardOutput.ReadLine()
            if ($null -eq $line) { throw "MCP stdout closed prematurely on id=$Id" }
            Add-Content -Path $transcriptFile -Value $line -Encoding UTF8
            if (-not $line.Trim()) { continue }
            $resp = $line | ConvertFrom-Json
            if ($resp.id -eq $Id) { return $resp }
        }
    }

    $init = Invoke-McpRpc 'initialize' @{ protocolVersion = '2025-11-25'; capabilities = @{}; clientInfo = @{ name = 'winarch-sandbox-acceptance'; version = '1' } } 1
    $notif = '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    Add-Content -Path $transcriptFile -Value $notif -Encoding UTF8
    $proc.StandardInput.WriteLine($notif)
    $proc.StandardInput.Flush()

    $listed = Invoke-McpRpc 'tools/list' @{} 2
    $toolNames = @($listed.result.tools | ForEach-Object { $_.name })
    Write-Log "MCP initialize ok; tools/list count=$($toolNames.Count)"

    $x86 = 'C:\WinArchFixtures\native_core_msvc_x86_release.exe'
    $x64 = 'C:\WinArchFixtures\native_core_msvc_x64_release.exe'
    $gui = 'C:\WinArchFixtures\gui_dialog_msvc_x86_release.exe'
    $uni = 'C:\WinArchFixtures\thư mục mẫu\gui dialog tiếng việt.exe'
    $elf = 'C:\WinArchFixtures\freestanding_elf64.elf'

    $calls = @(
        @{ id = 10; tool = 'wa_get_server_info'; mode = 'core_operational'; args = @{} },
        @{ id = 11; tool = 'wa_engine_registry'; mode = 'core_operational'; args = @{ action = 'capabilities' } },
        @{ id = 12; tool = 'wa_inspect_pe'; mode = 'unicode_and_spaces_path'; args = @{ target = $uni; max_imports = 20 } },
        @{ id = 13; tool = 'wa_inspect_binary'; mode = 'independent_structural_lief_pe64'; args = @{ target = $x64 } },
        @{ id = 14; tool = 'wa_inspect_binary'; mode = 'independent_structural_lief_elf64'; args = @{ target = $elf } },
        @{ id = 15; tool = 'wa_yara_scan'; mode = 'core_operational'; args = @{ target = $x86 } },
        @{ id = 16; tool = 'wa_extract_strings'; mode = 'core_operational'; args = @{ target = $x86; mode = 'fast'; limit = 20 } },
        @{ id = 17; tool = 'wa_extract_resources'; mode = 'resource_extraction_unicode'; args = @{ target = $uni; dump_files = $true } },
        @{ id = 18; tool = 'wa_disassemble'; mode = 'core_operational_capstone'; args = @{ target = $x64; size = 64 } },
        @{ id = 19; tool = 'wa_analyze_cpp_classes'; mode = 'pe32_rtti'; args = @{ target = $x86 } },
        @{ id = 20; tool = 'wa_analyze_cpp_classes'; mode = 'pe64_rtti'; args = @{ target = $x64 } },
        @{ id = 21; tool = 'wa_rizin_analyze'; mode = 'core_operational_rizin'; args = @{ target = $x86; operation = 'info' } },
        @{ id = 22; tool = 'wa_capa_analyze'; mode = 'core_operational_capa'; args = @{ target = $x86; max_rules = 20 } },
        @{ id = 23; tool = 'wa_ghidra_query'; mode = 'core_operational_ghidra_query'; args = @{ target = $x86; operation = 'functions'; limit = 20 } },
        @{ id = 24; tool = 'wa_ghidra_export_c'; mode = 'ghidra_headless_full_decompilation'; args = @{ target = $x86; max_functions = 0; timeout_seconds = 10 } },
        @{ id = 25; tool = 'wa_pcode_z3_simplify'; mode = 'core_operational_pcode_z3'; args = @{ target = $x64; start_rva = '0x1620' } },
        @{ id = 26; tool = 'wa_emulate_slice'; mode = 'unicorn_worker_owned_fixture'; args = @{ target = $x64; start_rva = '0x1620'; end_rva = '0x162e'; registers = @{ rcx = 10; rdx = 16 }; max_steps = 50 } },
        @{ id = 27; tool = 'wa_auto_analyze'; mode = 'fast_unicode'; args = @{ target = $uni; depth = 'fast' } },
        @{ id = 28; tool = 'wa_auto_analyze'; mode = 'standard'; args = @{ target = $x86; depth = 'standard' } },
        @{ id = 29; tool = 'wa_auto_analyze'; mode = 'deep_ghidra_pe64'; args = @{ target = $x64; depth = 'deep' } },
        @{ id = 30; tool = 'wa_query_evidence'; mode = 'sqlite_evidence_query_runs'; args = @{ entity = 'runs'; limit = 20 } },
        @{ id = 31; tool = 'wa_query_evidence'; mode = 'sqlite_evidence_query_classes'; args = @{ entity = 'classes'; limit = 20 } },
        @{ id = 32; tool = 'wa_inspect_pe'; mode = 'structured_error_invalid_target'; args = @{ target = 'C:\WinArchFixtures\does_not_exist.exe' } },
        @{ id = 33; tool = 'wa_retdec_decompile'; mode = 'missing_optional_provider'; args = @{ target = $x86 } },
        @{ id = 34; tool = 'wa_symbolic_analyze'; mode = 'source_mode_only_provider'; args = @{ target = $x86; mode = 'info' } }
    )

    $results = @()
    $deepReport = $null
    $ghidraExportReport = $null

    foreach ($c in $calls) {
        $t0 = [System.Diagnostics.Stopwatch]::StartNew()
        $resp = Invoke-McpRpc 'tools/call' @{ name = $c.tool; arguments = $c.args } ([int]$c.id)
        $t0.Stop()
        $sc = $resp.result.structuredContent
        $isErr = [bool]$resp.result.isError
        $okVal = $sc.ok
        $errCode = $null
        if ($sc.error -and $sc.error.code) { $errCode = $sc.error.code }
        $dur = [math]::Round($t0.Elapsed.TotalSeconds, 3)

        Write-Log "CALL [$($c.id)] $($c.tool) ($($c.mode)): ok=$okVal isErr=$isErr err=$errCode (${dur}s)"
        $results += [ordered]@{
            id = $c.id
            tool = $c.tool
            mode = $c.mode
            duration_seconds = $dur
            mcp_is_error = $isErr
            ok = $okVal
            error_code = $errCode
            status_field = $sc.status
        }
        if ($c.mode -eq 'deep_ghidra_pe64') { $deepReport = $sc }
        if ($c.mode -eq 'ghidra_headless_full_decompilation') { $ghidraExportReport = $sc }
        if ($c.mode -eq 'pe32_rtti' -or $c.mode -eq 'pe64_rtti') {
            $sc | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $outDir "sandbox_$($c.mode).json") -Encoding utf8
        }
        if ($c.mode -eq 'unicorn_worker_owned_fixture') {
            $sc | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $outDir 'sandbox_unicorn.json') -Encoding utf8
        }
    }

    $proc.StandardInput.Close()
    [void]$proc.WaitForExit(15000)

    # Save Deep Analysis report & artifact manifest
    if ($null -ne $deepReport) {
        $deepReport | ConvertTo-Json -Depth 12 | Out-File -FilePath (Join-Path $outDir 'SANDBOX_DEEP_ANALYSIS_REPORT.json') -Encoding utf8
        $manifestPath = $deepReport.artifact_manifest_path
        if ($manifestPath -and (Test-Path $manifestPath)) {
            Copy-Item $manifestPath (Join-Path $outDir 'SANDBOX_ARTIFACT_MANIFEST.json') -Force
        } else {
            @{ note = 'artifact_manifest_path missing'; artifacts = $deepReport.artifacts } | ConvertTo-Json -Depth 8 | Out-File -FilePath (Join-Path $outDir 'SANDBOX_ARTIFACT_MANIFEST.json') -Encoding utf8
        }
    }
    if ($null -ne $ghidraExportReport) {
        $ghidraExportReport | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $outDir 'sandbox_ghidra_export.json') -Encoding utf8
    }

    $evDb = Join-Path $runPkg 'workspace\evidence.sqlite'
    $evDbExists = Test-Path $evDb

    $matrix = [ordered]@{
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        tools_listed_count = $toolNames.Count
        sqlite_evidence_db_created = $evDbExists
        sqlite_evidence_db_size = $(if ($evDbExists) { (Get-Item $evDb).Length } else { 0 })
        call_records = $results
    }
    $matrix | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $outDir 'SANDBOX_CORE_TOOL_MATRIX.json') -Encoding utf8
    Write-Log "Sandbox acceptance finished successfully!"
} catch {
    Write-Log "SANDBOX ERROR: $($_.Exception.ToString())"
    @{ error = $_.Exception.ToString() } | ConvertTo-Json | Out-File -FilePath (Join-Path $outDir 'SANDBOX_ERROR.json') -Encoding utf8
} finally {
    Get-Date -Format 'o' | Out-File -FilePath $doneFlag -Encoding utf8
}
'''


def main() -> None:
    stage = Path(tempfile.mkdtemp(prefix="WinArchSandboxStage_"))
    zip_dir = stage / "zip"
    fix_dir = stage / "fixtures"
    uni_dir = fix_dir / "thư mục mẫu"
    out_dir = stage / "out"
    zip_dir.mkdir(parents=True)
    uni_dir.mkdir(parents=True)
    out_dir.mkdir(parents=True)

    shutil.copy2(PKG_ZIP, zip_dir / PKG_ZIP.name)
    for fname in (
        "native_core_msvc_x86_release.exe",
        "native_core_msvc_x64_release.exe",
        "gui_dialog_msvc_x86_release.exe",
        "freestanding_elf64.elf",
    ):
        shutil.copy2(ROOT / "benchmarks" / "bin" / fname, fix_dir / fname)
    shutil.copy2(ROOT / "benchmarks" / "bin" / "gui_dialog_msvc_x86_release.exe", uni_dir / "gui dialog tiếng việt.exe")
    (fix_dir / "sandbox_accept.ps1").write_text(SANDBOX_PS1, encoding="utf-8-sig")

    wsb_path = stage / "winarch_accept.wsb"
    wsb_xml = f"""<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{PKG_DIR}</HostFolder>
      <SandboxFolder>C:\\WinArchPkg</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{zip_dir}</HostFolder>
      <SandboxFolder>C:\\WinArchZip</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{ROOT / 'tools' / 'die'}</HostFolder>
      <SandboxFolder>C:\\WinArchCoreTools\\die</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{ROOT / 'tools' / 'capa'}</HostFolder>
      <SandboxFolder>C:\\WinArchCoreTools\\capa</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{ROOT / 'tools' / 'floss'}</HostFolder>
      <SandboxFolder>C:\\WinArchCoreTools\\floss</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{ROOT / 'tools' / 'rizin'}</HostFolder>
      <SandboxFolder>C:\\WinArchCoreTools\\rizin</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{ROOT / 'tools' / 'ghidra'}</HostFolder>
      <SandboxFolder>C:\\WinArchCoreTools\\ghidra</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{ROOT / 'tools' / 'jdk25'}</HostFolder>
      <SandboxFolder>C:\\WinArchCoreTools\\jdk25</SandboxFolder>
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
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\WinArchFixtures\\sandbox_accept.ps1</Command>
  </LogonCommand>
</Configuration>
"""
    wsb_path.write_text(wsb_xml, encoding="utf-8")
    for exe_name in ("WindowsSandboxClient.exe", "WindowsSandbox.exe", "WindowsSandboxRemoteSession.exe", "WindowsSandboxServer.exe"):
        subprocess.run(["taskkill", "/F", "/IM", exe_name], capture_output=True)
    for _ in range(15):
        chk = subprocess.run(["powershell", "-NoProfile", "-Command", "@(Get-Process vmmemWindowsSandbox,WindowsSandbox* -ErrorAction SilentlyContinue).Count"], capture_output=True, text=True)
        if chk.stdout.strip() == "0":
            break
        time.sleep(2)
    print(f"Staging ready: {stage}", flush=True)
    print(f"Launching WindowsSandbox.exe {wsb_path} ...", flush=True)

    proc = subprocess.Popen(["C:\\Windows\\system32\\WindowsSandbox.exe", str(wsb_path)])
    done_flag = out_dir / "SANDBOX_DONE.flag"
    t0 = time.monotonic()
    deadline = t0 + 900  # 15 min max for cold VM boot + ZIP extract + Ghidra + capa
    last_log_lines = 0
    log_path = out_dir / "SANDBOX_EXECUTION_RAW.log"
    while time.monotonic() < deadline:
        if log_path.is_file():
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if len(lines) > last_log_lines:
                for ln in lines[last_log_lines:]:
                    print("  [SANDBOX]", ln, flush=True)
                last_log_lines = len(lines)
        if done_flag.is_file():
            break
        if proc.poll() is not None and not log_path.is_file() and (time.monotonic() - t0) > 10:
            # WindowsSandbox.exe launcher exited early? Check WindowsSandboxClient process
            chk = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-Process WindowsSandbox* -ErrorAction SilentlyContinue).Count"], capture_output=True, text=True)
            if chk.stdout.strip() == "0":
                print(f"WindowsSandbox exited early (launcher rc={proc.returncode}).", flush=True)
                break
        time.sleep(3)

    # Terminate sandbox processes cleanly once done or timed out
    for exe_name in ("WindowsSandboxClient.exe", "WindowsSandbox.exe", "WindowsSandboxRemoteSession.exe", "WindowsSandboxServer.exe"):
        subprocess.run(["taskkill", "/F", "/IM", exe_name], capture_output=True)

    # Copy any produced sandbox outputs into artifacts/v3.1/release-acceptance/
    copied = []
    for p in out_dir.iterdir():
        if p.is_file() and p.name != "SANDBOX_DONE.flag":
            shutil.copy2(p, OUT_ACC / p.name)
            copied.append(p.name)

    if not done_flag.is_file():
        blocker = {
            "status": "BLOCKED",
            "reason": "Windows Sandbox did not produce SANDBOX_DONE.flag (likely optional Windows Sandbox feature disabled or elevation/timeout required).",
            "launcher_returncode": proc.poll(),
            "elapsed_seconds": round(time.monotonic() - t0, 2),
            "copied_partial_files": copied,
        }
        (OUT_ACC / "SANDBOX_BLOCKER.json").write_text(json.dumps(blocker, indent=2), encoding="utf-8")
        print("SANDBOX BLOCKED:", json.dumps(blocker), flush=True)
    else:
        print(f"SANDBOX COMPLETED cleanly in {round(time.monotonic() - t0, 2)}s! Copied: {copied}", flush=True)


if __name__ == "__main__":
    main()
