param(
    [switch]$SkipDownloads
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$toolRoot = Join-Path $projectRoot 'tools'
$recordRoot = Join-Path $projectRoot 'workspace\tool-install-2.0.0'
$downloadRoot = Join-Path $toolRoot '.downloads'
$headers = @{ 'User-Agent' = 'WinArch-MCP-2.0' }
New-Item -ItemType Directory -Force -Path $recordRoot, $downloadRoot | Out-Null

function Get-Repo([string]$repo) {
    $data = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo" -Headers $headers
    $data | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $recordRoot (($repo -replace '/', '-') + '.repo.json')) -Encoding utf8
    return $data
}

function Get-LatestRelease([string]$repo) {
    try {
        $data = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers
    } catch {
        return $null
    }
    $data | ConvertTo-Json -Depth 30 | Set-Content (Join-Path $recordRoot (($repo -replace '/', '-') + '.release.json')) -Encoding utf8
    return $data
}

function Download-VerifiedAsset($release, [string]$assetName, [string]$destination) {
    $asset = @($release.assets | Where-Object { $_.name -eq $assetName })[0]
    if (-not $asset) { throw "Release asset not found: $assetName" }
    if (-not (Test-Path -LiteralPath $destination)) {
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $destination -Headers $headers
    }
    $actual = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
    $published = if ($asset.digest -and $asset.digest.StartsWith('sha256:')) {
        $asset.digest.Substring(7).ToLowerInvariant()
    } else { $null }
    if ($published -and $actual -ne $published) {
        throw "Digest mismatch for $assetName"
    }
    [pscustomobject]@{
        asset = $assetName
        url = $asset.browser_download_url
        size = $asset.size
        sha256 = $actual
        published_sha256 = $published
        digest_status = if ($published) { 'matches-published-digest' } else { 'local-digest-only' }
    } | ConvertTo-Json | Set-Content (
        Join-Path $recordRoot ($assetName + '.verified.json')) -Encoding utf8
    return $destination
}

function Clone-Source([string]$repo, [string]$destination, [string]$ref = '') {
    if (-not (Test-Path -LiteralPath (Join-Path $destination '.git'))) {
        if (Test-Path -LiteralPath $destination) {
            throw "Destination exists without Git metadata: $destination"
        }
        if ($ref) {
            git clone --depth 1 --branch $ref "https://github.com/$repo.git" $destination
        } else {
            git clone --depth 1 "https://github.com/$repo.git" $destination
        }
        if ($LASTEXITCODE -ne 0) { throw "Source clone failed: $repo" }
    }
    $commit = (git -C $destination rev-parse HEAD).Trim()
    [pscustomobject]@{ repo = $repo; commit = $commit; path = $destination } |
        ConvertTo-Json | Set-Content (Join-Path $recordRoot (($repo -replace '/', '-') + '.source.json')) -Encoding utf8
}

if (-not $SkipDownloads) {
    $peSieve = Get-LatestRelease 'hasherezade/pe-sieve'
    if (-not $peSieve) { throw 'pe-sieve has no published release.' }
    $peDir = Join-Path $toolRoot 'pe-sieve'
    New-Item -ItemType Directory -Force -Path $peDir | Out-Null
    foreach ($assetName in @('pe-sieve32.exe', 'pe-sieve64.exe')) {
        Download-VerifiedAsset $peSieve $assetName (Join-Path $peDir $assetName) | Out-Null
    }

    $tiny = Get-LatestRelease 'hasherezade/tiny_tracer'
    if (-not $tiny) { throw 'Unable to read tiny_tracer release metadata.' }
    Clone-Source 'hasherezade/tiny_tracer' (Join-Path $toolRoot 'tiny-tracer') $tiny.tag_name

    $novmp = Get-LatestRelease 'can1357/NoVmp'
    $novmpDir = Join-Path $toolRoot 'novmp'
    if ($novmp -and @($novmp.assets | Where-Object { $_.name -eq 'NoVmp.exe' }).Count -eq 1) {
        New-Item -ItemType Directory -Force -Path $novmpDir | Out-Null
        Download-VerifiedAsset $novmp 'NoVmp.exe' (Join-Path $novmpDir 'NoVmp.exe') | Out-Null
    } else {
        Clone-Source 'can1357/NoVmp' $novmpDir
    }
}

$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw "Missing virtual environment: $python" }
& $python -m pip uninstall -y frida-tools
& $python -m pip install 'frida>=17.26,<18' capstone unicorn
if ($LASTEXITCODE -ne 0) { throw 'Required analysis dependencies did not install.' }
$fridaEnv = Join-Path $toolRoot 'frida-cli'
if (-not (Test-Path -LiteralPath (Join-Path $fridaEnv 'Scripts\python.exe'))) {
    & $python -m venv $fridaEnv
    if ($LASTEXITCODE -ne 0) { throw 'Cannot create the Frida CLI environment.' }
}
& (Join-Path $fridaEnv 'Scripts\python.exe') -m pip install frida-tools
if ($LASTEXITCODE -ne 0) { throw 'Frida CLI installation failed.' }
$qilingStatus = 'skipped-python314-pillow-incompatibility'
# Qiling 1.4.6 transitively pins Pillow <11, which has no Python 3.14 wheel.
# Do not leave an incomplete --no-deps installation in the working environment.
& $python -m pip uninstall -y qiling
if ([int](& $python -c "import sys; print(sys.version_info.minor)") -lt 14) {
    & $python -m pip install qiling
    $qilingStatus = if ($LASTEXITCODE -eq 0) { 'installed' } else { 'dependency-install-failed' }
}
& $python -c "import frida, capstone, unicorn; print('frida=' + frida.__version__); print('capstone=' + capstone.__version__); print('unicorn=' + unicorn.__version__)"
[pscustomobject]@{
    date = '2026-11-30'
    python = & $python -c "import sys; print(sys.version.split()[0])"
    qiling = $qilingStatus
    frida_cli = 'tools/frida-cli (websockets <14 conflicts with FastMCP >=15)'
    pe_sieve32 = Test-Path (Join-Path $toolRoot 'pe-sieve\pe-sieve32.exe')
    pe_sieve64 = Test-Path (Join-Path $toolRoot 'pe-sieve\pe-sieve64.exe')
    tiny_tracer_source = Test-Path (Join-Path $toolRoot 'tiny-tracer')
    novmp = Test-Path (Join-Path $toolRoot 'novmp\NoVmp.exe')
} | ConvertTo-Json | Set-Content (Join-Path $recordRoot 'install-summary.json') -Encoding utf8
