param(
    [ValidateSet('All', 'Static', 'Decompilers', 'Android', 'Python')]
    [string]$Suite = 'All',
    [switch]$SkipExisting = $true
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$toolRoot = Join-Path $projectRoot 'tools'
$downloadRoot = Join-Path $toolRoot '.downloads'
$recordRoot = Join-Path $projectRoot 'workspace\tool-install-3.0.0'
$headers = @{ 'User-Agent' = 'WinArch-MCP-3.0' }
New-Item -ItemType Directory -Force -Path $toolRoot, $downloadRoot, $recordRoot | Out-Null

function Get-LatestRelease([string]$Repository) {
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repository/releases/latest" -Headers $headers
    $rel | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $recordRoot (($Repository -replace '/', '-') + '.release.json')) -Encoding utf8
    return $rel
}

function Get-Asset($Release, [string]$Pattern) {
    $matches = @($Release.assets | Where-Object { $_.name -match $Pattern })
    if ($matches.Count -lt 1) {
        throw "No release asset matching '$Pattern' in $($Release.tag_name)."
    }
    return $matches[0]
}

function Download-Asset($Asset) {
    $archive = Join-Path $downloadRoot $Asset.name
    if (-not (Test-Path -LiteralPath $archive)) {
        Write-Host "Downloading $($Asset.name) ($([math]::Round($Asset.size/1MB, 1)) MiB)..."
        Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $archive -Headers $headers
    }
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Asset.digest -and $Asset.digest.StartsWith('sha256:')) {
        $expected = $Asset.digest.Substring(7).ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for $($Asset.name): expected $expected, got $actual"
        }
    }
    return [string]$archive
}

function Install-Archive($Asset, [string]$Destination, [string]$RequiredRelPath, [bool]$FlattenSingleDir = $false) {
    $required = Join-Path $Destination $RequiredRelPath
    if ($SkipExisting -and (Test-Path -LiteralPath $required)) {
        Write-Output "[OK] Already installed: $required"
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
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to extract $archive with tar.exe (exit $LASTEXITCODE)."
            }
        } else {
            throw "Unsupported archive format: $archive"
        }

        $source = $stage
        if ($FlattenSingleDir) {
            $dirs = @(Get-ChildItem -LiteralPath $stage -Directory)
            $files = @(Get-ChildItem -LiteralPath $stage -File)
            if ($dirs.Count -eq 1 -and $files.Count -eq 0) {
                $source = $dirs[0].FullName
            }
        }
        if (Test-Path -LiteralPath $Destination) {
            Remove-Item -LiteralPath $Destination -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Destination) | Out-Null
        Move-Item -LiteralPath $source -Destination $Destination
        if (-not (Test-Path -LiteralPath $required)) {
            throw "Expected file missing after extraction: $required"
        }
        Write-Output "[INSTALLED] $required"
    } finally {
        if (Test-Path -LiteralPath $stage) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($Suite -in @('All', 'Static')) {
    Write-Output "=== Installing Static Analysis Engines (capa, FLOSS, Rizin) ==="
    $capa = Get-LatestRelease 'mandiant/capa'
    Install-Archive (Get-Asset $capa '^capa-.*-windows\.zip$') (Join-Path $toolRoot 'capa') 'capa.exe' $false

    $floss = Get-LatestRelease 'mandiant/flare-floss'
    Install-Archive (Get-Asset $floss '^floss-.*-windows\.zip$') (Join-Path $toolRoot 'floss') 'floss.exe' $false

    $rizin = Get-LatestRelease 'rizinorg/rizin'
    Install-Archive (Get-Asset $rizin '^rizin-windows-static-.*\.zip$') (Join-Path $toolRoot 'rizin') 'bin\rizin.exe' $true
}

if ($Suite -in @('All', 'Decompilers')) {
    Write-Output "=== Installing Cross-Check Decompiler (RetDec) ==="
    $retdec = Get-LatestRelease 'avast/retdec'
    Install-Archive (Get-Asset $retdec '^RetDec-.*-Windows-Release\.7z$') (Join-Path $toolRoot 'retdec') 'bin\retdec-decompiler.exe' $true
}

if ($Suite -in @('All', 'Android')) {
    Write-Output "=== Installing Android Engines (JADX, Apktool) ==="
    $jadx = Get-LatestRelease 'skylot/jadx'
    Install-Archive (Get-Asset $jadx '^jadx-\d.*\.zip$') (Join-Path $toolRoot 'jadx') 'bin\jadx.bat' $false

    $apktool = Get-LatestRelease 'iBotPeaches/Apktool'
    $jarAsset = Get-Asset $apktool '^apktool_.*\.jar$'
    $apktoolDir = Join-Path $toolRoot 'apktool'
    $apktoolJar = Join-Path $apktoolDir 'apktool.jar'
    if (-not ($SkipExisting -and (Test-Path -LiteralPath $apktoolJar))) {
        $downloaded = Download-Asset $jarAsset
        New-Item -ItemType Directory -Force -Path $apktoolDir | Out-Null
        Copy-Item -LiteralPath $downloaded -Destination $apktoolJar -Force
        Write-Output "[INSTALLED] $apktoolJar"
    } else {
        Write-Output "[OK] Already installed: $apktoolJar"
    }
}

if ($Suite -in @('All', 'Python')) {
    Write-Output "=== Installing Python Analysis Libraries (LIEF, YARA-X, Capstone, Unicorn, angr, Triton) ==="
    $python = Join-Path $projectRoot '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $python) {
        & $python -m pip install lief yara-x capstone unicorn angr
        & $python -m pip install --pre triton-library
    } else {
        Write-Output "[WARN] .venv not found at $python; run start.bat first."
    }
}

Write-Output "=== Win-Arch 3.0 Engine Installation Complete ==="
