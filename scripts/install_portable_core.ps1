<#
.SYNOPSIS
    Win-Arch 3.1.0 — Standalone Portable Core Engine Bootstrap Installer.
.DESCRIPTION
    Installs and cryptographically + operationally verifies ONLY the external portable engines
    required by WinArch Portable Core (17/17 Core MCP tools):
      - jdk25 (Eclipse Temurin OpenJDK 25 portable ZIP)
      - ghidra (NSA Ghidra 12.2 Headless ZIP)
      - diec (Detect It Easy 3.21 portable ZIP)
      - rizin (Rizin 0.9.1 static Windows ZIP)
      - capa (FLARE capa 10.0.0 ZIP)
      - floss (FLARE FLOSS 3.2.0 ZIP)

    Profile Separation:
      - Zero Python, pip, .venv, Visual Studio, or global PATH/system DLL dependency.
      - Always uses pinned URLs and SHA-256 digests from engines.lock.json (never silently queries latest).
      - Does NOT install optional providers (RetDec, angr, Triton, JADX, Apktool, x64dbg, dnSpyEx).
      - Never relies on file presence alone: executes actual version and callable smoke checks.
#>
param(
    [switch]$VerifyOnly = $false,
    [switch]$Reinstall = $false,
    [string]$ReportPath = ""
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$toolRoot = Join-Path $projectRoot 'tools'
$downloadRoot = Join-Path $toolRoot '.downloads'
$lockPath = Join-Path $projectRoot 'engines.lock.json'
$headers = @{ 'User-Agent' = 'WinArch-Portable-Core-3.1.0' }

if (-not (Test-Path -LiteralPath $lockPath)) {
    Write-Error "Missing lockfile: $lockPath. Cannot install pinned Core engines without engines.lock.json."
    exit 1
}

New-Item -ItemType Directory -Force -Path $toolRoot, $downloadRoot | Out-Null

$parsedLock = Get-Content -Raw -LiteralPath $lockPath | ConvertFrom-Json
$lockData = @{}
foreach ($entry in $parsedLock.engines) {
    $lockData[$entry.engine_id] = $entry
}

# Strictly required Portable Core external engines (in install dependency order: jdk25 before ghidra)
$coreSpecs = @(
    @{ Id = 'jdk25';  Flatten = $true;  VerifyRel = 'bin\java.exe' },
    @{ Id = 'ghidra'; Flatten = $true;  VerifyRel = 'support\analyzeHeadless.bat' },
    @{ Id = 'diec';   Flatten = $true;  VerifyRel = 'diec.exe' },
    @{ Id = 'rizin';  Flatten = $true;  VerifyRel = 'bin\rizin.exe' },
    @{ Id = 'capa';   Flatten = $false; VerifyRel = 'capa.exe' },
    @{ Id = 'floss';  Flatten = $false; VerifyRel = 'floss.exe' }
)

function Get-ExpectedArchiveHash($Entry) {
    if ($Entry.published_sha256) { return $Entry.published_sha256.ToLowerInvariant() }
    if ($Entry.verified_archive_sha256) { return $Entry.verified_archive_sha256.ToLowerInvariant() }
    throw "Lockfile entry '$($Entry.engine_id)' is missing an archive SHA-256 hash; refusing unpinned download."
}

function Invoke-CoreDownloadAndExtract($Spec) {
    $id = $Spec.Id
    if (-not $lockData.ContainsKey($id)) {
        throw "Required Portable Core engine '$id' missing from $lockPath."
    }
    $entry = $lockData[$id]
    if (-not $entry.download_url -or $entry.download_url -match '/releases/latest') {
        throw "Refusing unpinned download URL for '$id': $($entry.download_url)"
    }
    $expectedArchiveHash = Get-ExpectedArchiveHash $entry
    $destDir = Join-Path $projectRoot ($entry.install_dir -replace '/', '\')
    $targetExe = Join-Path $projectRoot ($entry.executable_relpath -replace '/', '\')

    # Check if already cleanly installed with matching binary hash
    if (-not $Reinstall -and (Test-Path -LiteralPath $targetExe)) {
        $existingHash = (Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($entry.installed_binary_sha256 -and $existingHash -eq $entry.installed_binary_sha256.ToLowerInvariant()) {
            Write-Host "[OK] $id already matches pinned SHA-256 ($($entry.release_tag))"
            return
        }
        Write-Host "[UPDATE] $id binary hash differs from pinned $($entry.release_tag); reinstalling..."
    }

    $archivePath = Join-Path $downloadRoot $entry.asset_filename
    if ($Reinstall -and (Test-Path -LiteralPath $archivePath)) {
        Remove-Item -LiteralPath $archivePath -Force
    }
    if (-not (Test-Path -LiteralPath $archivePath)) {
        Write-Host "[DOWNLOAD] $id ($($entry.release_tag)): $($entry.asset_filename)..."
        Invoke-WebRequest -Uri $entry.download_url -OutFile $archivePath -Headers $headers -UseBasicParsing
    }

    $actualArchiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualArchiveHash -ne $expectedArchiveHash) {
        Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue
        throw "Archive SHA-256 mismatch for $id ($($entry.asset_filename)): expected $expectedArchiveHash, got $actualArchiveHash"
    }
    Write-Host "[SHA256 OK] $($entry.asset_filename) = $actualArchiveHash"

    $stage = Join-Path $downloadRoot ('core-stage-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        Expand-Archive -LiteralPath $archivePath -DestinationPath $stage -Force
        $sourceDir = $stage
        if ($Spec.Flatten) {
            $dirs = @(Get-ChildItem -LiteralPath $stage -Directory)
            $files = @(Get-ChildItem -LiteralPath $stage -File)
            if ($dirs.Count -eq 1 -and $files.Count -eq 0) {
                $sourceDir = $dirs[0].FullName
            }
        }
        if (Test-Path -LiteralPath $destDir) {
            Remove-Item -LiteralPath $destDir -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destDir) | Out-Null
        Move-Item -LiteralPath $sourceDir -Destination $destDir
        if (-not (Test-Path -LiteralPath $targetExe)) {
            throw "Expected executable missing after extracting ${id}: $targetExe"
        }
        $actualBinHash = (Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($entry.installed_binary_sha256 -and ($actualBinHash -ne $entry.installed_binary_sha256.ToLowerInvariant())) {
            throw "Extracted binary SHA-256 mismatch for ${id}: expected $($entry.installed_binary_sha256), got $actualBinHash"
        }
        Write-Host "[INSTALLED] $id -> $targetExe"
    } finally {
        if (Test-Path -LiteralPath $stage) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-CoreEngineCallable($Spec) {
    $id = $Spec.Id
    $entry = $lockData[$id]
    $targetExe = Join-Path $projectRoot ($entry.executable_relpath -replace '/', '\')
    $record = [ordered]@{
        engine_id = $id
        release_tag = $entry.release_tag
        executable = $targetExe
        exists = $false
        hash_verified = $false
        callable = $false
        observed_version = $null
        exit_code = $null
        status = 'FAILED'
    }

    if (-not (Test-Path -LiteralPath $targetExe)) {
        return [pscustomobject]$record
    }
    $record.exists = $true

    $actualBinHash = (Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($entry.installed_binary_sha256 -and ($actualBinHash -ne $entry.installed_binary_sha256.ToLowerInvariant())) {
        $record.status = 'HASH_MISMATCH'
        return [pscustomobject]$record
    }
    $record.hash_verified = $true

    # Execute actual callable version / smoke checks (never rely on Test-Path alone)
    $oldPrevErr = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        switch ($id) {
            'jdk25' {
                $out = & $targetExe -version 2>&1 | Out-String
                $rc = $LASTEXITCODE
                $record.exit_code = $rc
                $record.observed_version = ($out.Trim() -split "`r?`n")[0]
                $record.callable = ($rc -eq 0 -and $out -match '25\.')
            }
            'ghidra' {
                $jdk25Home = Join-Path $projectRoot 'tools\jdk25'
                $appProps = Join-Path $projectRoot 'tools\ghidra\Ghidra\application.properties'
                $verText = if (Test-Path -LiteralPath $appProps) {
                    ([regex]::Match((Get-Content -Raw $appProps), '(?m)^application\.version=([^\r\n]+)')).Groups[1].Value.Trim()
                } else { '' }
                $prevJavaHome = $env:JAVA_HOME
                $env:JAVA_HOME = $jdk25Home
                try {
                    # Pipe empty stdin so launch.bat never hangs on 'pause', proving JVM + AnalyzeHeadless execution
                    $out = ("" | & $targetExe 2>&1 | Out-String)
                    $rc = $LASTEXITCODE
                } finally {
                    if ($null -eq $prevJavaHome) { Remove-Item Env:\JAVA_HOME -ErrorAction SilentlyContinue } else { $env:JAVA_HOME = $prevJavaHome }
                }
                $record.exit_code = $rc
                $record.observed_version = "ghidra=$verText"
                $record.callable = ($verText -eq '12.2' -and ($out -match 'Headless Analyzer Usage:\s*analyzeHeadless'))
            }
            'diec' {
                $out = & $targetExe --version 2>&1 | Out-String
                $rc = $LASTEXITCODE
                $record.exit_code = $rc
                $record.observed_version = $out.Trim()
                $smokeOk = ($rc -eq 0 -and $out -match 'die')
                $emuWorker = Join-Path $projectRoot 'tools\winarch-emulator.exe'
                if ($smokeOk -and (Test-Path -LiteralPath $emuWorker)) {
                    $jsonOut = & $targetExe -j $emuWorker 2>&1 | Out-String
                    $smokeOk = ($LASTEXITCODE -eq 0 -and $jsonOut -match '"detects"')
                }
                $record.callable = $smokeOk
            }
            'rizin' {
                $out = & $targetExe -v 2>&1 | Out-String
                $rc = $LASTEXITCODE
                $record.exit_code = $rc
                $record.observed_version = ($out.Trim() -split "`r?`n")[0]
                $record.callable = ($rc -eq 0 -and $out -match 'rizin')
            }
            'capa' {
                $out = & $targetExe --version 2>&1 | Out-String
                $rc = $LASTEXITCODE
                $record.exit_code = $rc
                $record.observed_version = $out.Trim()
                $record.callable = ($rc -eq 0 -and $out -match 'capa')
            }
            'floss' {
                $out = & $targetExe --version 2>&1 | Out-String
                $rc = $LASTEXITCODE
                $record.exit_code = $rc
                $record.observed_version = $out.Trim()
                $record.callable = ($rc -eq 0 -and $out -match 'floss')
            }
        }
    } finally {
        $ErrorActionPreference = $oldPrevErr
    }

    if ($record.hash_verified -and $record.callable) {
        $record.status = 'VERIFIED_CALLABLE'
    }
    return [pscustomobject]$record
}

if (-not $VerifyOnly) {
    foreach ($spec in $coreSpecs) {
        Invoke-CoreDownloadAndExtract $spec
    }
}

$results = @()
$failures = 0
foreach ($spec in $coreSpecs) {
    $res = Test-CoreEngineCallable $spec
    $results += $res
    Write-Host "[$($res.status)] $($res.engine_id) ($($res.release_tag)) version='$($res.observed_version)' exit=$($res.exit_code)"
    if ($res.status -ne 'VERIFIED_CALLABLE') {
        $failures++
    }
}

# Verify bundled isolated emulator worker if present (part of Portable ZIP)
$workerExe = Join-Path $projectRoot 'tools\winarch-emulator.exe'
$workerOk = Test-Path -LiteralPath $workerExe
if ($workerOk) {
    $oldPrevErr = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $wOut = & $workerExe 2>&1 | Out-String
    $wRc = $LASTEXITCODE
    $ErrorActionPreference = $oldPrevErr
    # Expect clean CLI usage response (exit 1 with 'Expected request.json and result.json paths.') rather than DLL/crash
    $workerCallable = ($wRc -in @(0, 1, 2) -and $wOut -match 'Expected request\.json|usage|winarch|emulat')
    Write-Host "[$(if ($workerCallable) {'VERIFIED_CALLABLE'} else {'FAILED'})] winarch-emulator.exe exit=$wRc"
    if (-not $workerCallable) { $failures++ }
}

$reportObj = [ordered]@{
    generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    profile = 'PortableCore'
    python_required = $false
    venv_required = $false
    lockfile = $lockPath
    verify_only = [bool]$VerifyOnly
    all_core_engines_verified = ($failures -eq 0)
    failures = $failures
    engines = $results
}

if ($ReportPath) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ReportPath) | Out-Null
    $reportObj | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ReportPath -Encoding utf8
}

if ($failures -gt 0) {
    Write-Error "Portable Core verification failed: $failures engine check(s) failed."
    exit 1
}

Write-Host "=== Win-Arch 3.1.0 Portable Core Bootstrap COMPLETE (6/6 external Core engines callable + SHA-256 verified, zero Python required) ==="
exit 0
