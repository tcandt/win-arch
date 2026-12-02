param(
    [ValidateSet('PortableCore', 'AllExternal', 'All', 'Static', 'Decompilers', 'Android', 'SourceDev', 'Python')]
    [string]$Suite = 'PortableCore',
    [switch]$UseLockfile = $true,
    [switch]$VerifyOnly = $false,
    [switch]$Reinstall = $false,
    [switch]$IncludePython = $false
)

if ($Suite -eq 'PortableCore') {
    $coreScript = Join-Path $PSScriptRoot 'install_portable_core.ps1'
    & $coreScript -VerifyOnly:$VerifyOnly -Reinstall:$Reinstall
    exit $LASTEXITCODE
}

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$toolRoot = Join-Path $projectRoot 'tools'
$downloadRoot = Join-Path $toolRoot '.downloads'
$recordRoot = Join-Path $projectRoot 'workspace\tool-install-3.1.0'
$lockPath = Join-Path $projectRoot 'engines.lock.json'
$headers = @{ 'User-Agent' = 'WinArch-MCP-3.1' }
New-Item -ItemType Directory -Force -Path $toolRoot, $downloadRoot, $recordRoot | Out-Null

$lockData = @{}
if ($UseLockfile -and (Test-Path -LiteralPath $lockPath)) {
    $parsed = Get-Content -Raw -LiteralPath $lockPath | ConvertFrom-Json
    foreach ($entry in $parsed.engines) {
        $lockData[$entry.engine_id] = $entry
    }
    Write-Host "Loaded pinned lockfile: $lockPath ($($lockData.Count) engines)"
}

function Verify-InstalledEngines {
    $okCount = 0
    $failCount = 0
    foreach ($kv in $lockData.GetEnumerator()) {
        $e = $kv.Value
        $exe = Join-Path $projectRoot $e.executable_relpath
        if (Test-Path -LiteralPath $exe) {
            $sha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
            $match = (-not $e.installed_binary_sha256) -or ($sha -eq $e.installed_binary_sha256.ToLowerInvariant())
            if ($match) {
                Write-Host "[VERIFIED] $($e.engine_id): $exe ($($e.provenance_status))"
                $okCount++
            } else {
                Write-Host "[HASH_MISMATCH] $($e.engine_id): expected $($e.installed_binary_sha256), got $sha"
                $failCount++
            }
        } else {
            Write-Host "[MISSING] $($e.engine_id): $exe"
            $failCount++
        }
    }
    Write-Host "Verification complete: verified=$okCount, missing_or_mismatch=$failCount"
    if ($failCount -gt 0) { exit 1 }
}

if ($VerifyOnly) {
    Verify-InstalledEngines
    exit 0
}

function Get-AssetSpec([string]$EngineId, [string]$Repository, [string]$Pattern) {
    if ($UseLockfile -and $lockData.ContainsKey($EngineId) -and $lockData[$EngineId].download_url) {
        $e = $lockData[$EngineId]
        return [pscustomobject]@{
            name = $e.asset_filename
            browser_download_url = $e.download_url
            expected_sha256 = if ($e.published_sha256) { $e.published_sha256 } else { $e.verified_archive_sha256 }
            provenance = $e.provenance_status
        }
    }
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repository/releases/latest" -Headers $headers
    $rel | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $recordRoot (($Repository -replace '/', '-') + '.release.json')) -Encoding utf8
    $matches = @($rel.assets | Where-Object { $_.name -match $Pattern })
    if ($matches.Count -lt 1) { throw "No release asset matching '$Pattern' in $($rel.tag_name)." }
    $a = $matches[0]
    $pub = if ($a.digest -and $a.digest.StartsWith('sha256:')) { $a.digest.Substring(7).ToLowerInvariant() } else { $null }
    return [pscustomobject]@{
        name = $a.name
        browser_download_url = $a.browser_download_url
        expected_sha256 = $pub
        provenance = if ($pub) { 'UPSTREAM_DIGEST_VERIFIED' } else { 'CHECKSUM_LOCALLY_RECORDED' }
    }
}

function Download-Asset($Asset) {
    $archive = Join-Path $downloadRoot $Asset.name
    if ($Reinstall -and (Test-Path -LiteralPath $archive)) {
        Remove-Item -LiteralPath $archive -Force
    }
    if (-not (Test-Path -LiteralPath $archive)) {
        Write-Host "Downloading $($Asset.name)..."
        Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $archive -Headers $headers
    }
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Asset.expected_sha256 -and ($actual -ne $Asset.expected_sha256.ToLowerInvariant())) {
        throw "SHA-256 mismatch for $($Asset.name): expected $($Asset.expected_sha256), got $actual"
    }
    return [string]$archive
}

function Install-Archive($Asset, [string]$Destination, [string]$RequiredRelPath, [bool]$FlattenSingleDir = $false) {
    $required = Join-Path $Destination $RequiredRelPath
    if (-not $Reinstall -and (Test-Path -LiteralPath $required)) {
        Write-Host "[OK] Already installed: $required"
        return
    }
    $archive = Download-Asset $Asset
    $stage = Join-Path $downloadRoot ('stage-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        if ($archive.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) {
            Expand-Archive -LiteralPath $archive -DestinationPath $stage -Force
        } elseif ($archive.EndsWith('.7z', [StringComparison]::OrdinalIgnoreCase)) {
            & tar.exe -xf $archive -C $stage
            if ($LASTEXITCODE -ne 0) { throw "Failed to extract $archive with tar.exe (exit $LASTEXITCODE)." }
        } else {
            throw "Unsupported archive format: $archive"
        }
        $source = $stage
        if ($FlattenSingleDir) {
            $dirs = @(Get-ChildItem -LiteralPath $stage -Directory)
            $files = @(Get-ChildItem -LiteralPath $stage -File)
            if ($dirs.Count -eq 1 -and $files.Count -eq 0) { $source = $dirs[0].FullName }
        }
        if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Destination) | Out-Null
        Move-Item -LiteralPath $source -Destination $Destination
        if (-not (Test-Path -LiteralPath $required)) { throw "Expected file missing after extraction: $required" }
        Write-Host "[INSTALLED] $required ($($Asset.provenance))"
    } finally {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

if ($Suite -in @('All', 'AllExternal', 'Static')) {
    Install-Archive (Get-AssetSpec 'capa' 'mandiant/capa' '^capa-.*-windows\.zip$') (Join-Path $toolRoot 'capa') 'capa.exe' $false
    Install-Archive (Get-AssetSpec 'floss' 'mandiant/flare-floss' '^floss-.*-windows\.zip$') (Join-Path $toolRoot 'floss') 'floss.exe' $false
    Install-Archive (Get-AssetSpec 'rizin' 'rizinorg/rizin' '^rizin-windows-static-.*\.zip$') (Join-Path $toolRoot 'rizin') 'bin\rizin.exe' $true
    Install-Archive (Get-AssetSpec 'diec' 'horsicq/DIE-engine' '^die_win64_portable_.*\.zip$') (Join-Path $toolRoot 'die') 'diec.exe' $true
    Install-Archive (Get-AssetSpec 'jdk25' 'adoptium/temurin25-binaries' '^OpenJDK25U-jdk_x64_windows_hotspot_.*\.zip$') (Join-Path $toolRoot 'jdk25') 'bin\java.exe' $true
    Install-Archive (Get-AssetSpec 'ghidra' 'NationalSecurityAgency/ghidra' '^ghidra_.*_PUBLIC_.*\.zip$') (Join-Path $toolRoot 'ghidra') 'support\analyzeHeadless.bat' $true
}

if ($Suite -in @('All', 'AllExternal', 'Decompilers')) {
    Install-Archive (Get-AssetSpec 'retdec' 'avast/retdec' '^RetDec-.*-Windows-Release\.7z$') (Join-Path $toolRoot 'retdec') 'bin\retdec-decompiler.exe' $true
}

if ($Suite -in @('All', 'AllExternal', 'Android')) {
    Install-Archive (Get-AssetSpec 'jadx' 'skylot/jadx' '^jadx-\d.*\.zip$') (Join-Path $toolRoot 'jadx') 'bin\jadx.bat' $false
    $apkSpec = Get-AssetSpec 'apktool' 'iBotPeaches/Apktool' '^apktool_.*\.jar$'
    $apkDir = Join-Path $toolRoot 'apktool'
    $apkJar = Join-Path $apkDir 'apktool.jar'
    if ($Reinstall -or -not (Test-Path -LiteralPath $apkJar)) {
        $downloaded = Download-Asset $apkSpec
        New-Item -ItemType Directory -Force -Path $apkDir | Out-Null
        Copy-Item -LiteralPath $downloaded -Destination $apkJar -Force
        Write-Host "[INSTALLED] $apkJar ($($apkSpec.provenance))"
    } else {
        Write-Host "[OK] Already installed: $apkJar"
    }
}

# Source Development Python profile ONLY when explicitly requested (-Suite SourceDev / Python or -IncludePython)
if ($IncludePython -or ($Suite -in @('SourceDev', 'Python'))) {
    $python = Join-Path $projectRoot '.venv\Scripts\python.exe'
    $reqLock = Join-Path $projectRoot 'requirements.lock'
    if (-not (Test-Path -LiteralPath $python)) { throw "Missing .venv at $python" }
    if ($UseLockfile -and (Test-Path -LiteralPath $reqLock)) {
        & $python -m pip install -r $reqLock
        if ($LASTEXITCODE -ne 0) { throw "pip install -r requirements.lock failed (exit $LASTEXITCODE)." }
    } else {
        & $python -m pip install lief yara-x capstone unicorn angr
        if ($LASTEXITCODE -ne 0) { throw "pip install analysis libs failed." }
        & $python -m pip install --pre triton-library
        if ($LASTEXITCODE -ne 0) { throw "pip install triton-library failed." }
    }
}

Write-Host "=== Win-Arch 3.1 Engine Installation Complete ==="
