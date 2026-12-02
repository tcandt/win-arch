param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('JavaGhidra', 'Debugger')]
    [string]$Phase,
    [switch]$UseLockfile = $true
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$toolRoot = Join-Path $projectRoot 'tools'
$downloadRoot = Join-Path $toolRoot '.downloads'
$recordRoot = Join-Path $projectRoot 'workspace\tool-install-2026-11-30'
$lockPath = Join-Path $projectRoot 'engines.lock.json'
New-Item -ItemType Directory -Force -Path $downloadRoot, $recordRoot | Out-Null
$headers = @{ 'User-Agent' = 'WinArch-MCP-Portable-Setup' }

if ($UseLockfile -and $Phase -eq 'JavaGhidra' -and (Test-Path -LiteralPath $lockPath)) {
    Write-Output "Delegating pinned Java+Ghidra installation to scripts\install_portable_core.ps1..."
    & (Join-Path $PSScriptRoot 'install_portable_core.ps1')
    exit $LASTEXITCODE
}

function Get-Release([string]$Repository) {
    $release = Invoke-RestMethod "https://api.github.com/repos/$Repository/releases/latest" -Headers $headers
    $recordName = ($Repository -replace '/', '-') + '-release.json'
    $release | ConvertTo-Json -Depth 30 | Set-Content (Join-Path $recordRoot $recordName) -Encoding utf8
    return $release
}

function Get-Asset($Release, [string]$Pattern) {
    $assets = @($Release.assets | Where-Object { $_.name -match $Pattern })
    if ($assets.Count -ne 1) { throw "Expected exactly one release asset matching $Pattern; found $($assets.Count)." }
    return $assets[0]
}

function Get-VerifiedZip($Asset) {
    $archivePath = Join-Path $downloadRoot $Asset.name
    if (-not (Test-Path -LiteralPath $archivePath)) {
        Write-Output "Downloading $($Asset.name) ($([math]::Round($Asset.size/1MB,1)) MiB)"
        Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $archivePath -Headers $headers
    }
    $actual = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $Asset.digest -or -not $Asset.digest.StartsWith('sha256:')) {
        throw "No release SHA-256 digest published for $($Asset.name)."
    }
    if ($actual -ne $Asset.digest.Substring(7)) { throw "Digest mismatch: $archivePath" }
    [pscustomobject]@{asset=$Asset.name; sha256=$actual; url=$Asset.browser_download_url; size=$Asset.size} |
        ConvertTo-Json | Set-Content (Join-Path $recordRoot ($Asset.name + '.verified.json')) -Encoding utf8
    Write-Output "Verified SHA-256: $($Asset.name)"
    return $archivePath
}

function Install-Zip($Asset, [string]$Destination, [string]$RequiredFile, [bool]$Flatten) {
    $required = Join-Path $Destination $RequiredFile
    if (Test-Path -LiteralPath $required) {
        Write-Output "Already installed: $required"
        return
    }
    if (Test-Path -LiteralPath $Destination) { throw "Destination exists but is incomplete; preserve it and inspect: $Destination" }
    # Get-VerifiedZip also emits progress; select its last output (the returned path).
    $archive = @(Get-VerifiedZip $Asset)
    $archive[0..($archive.Count-2)] | Write-Output
    $archivePath = [string]$archive[-1]
    $stage = Join-Path $downloadRoot ('extract-' + [Guid]::NewGuid().ToString('N'))
    Expand-Archive -LiteralPath $archivePath -DestinationPath $stage
    $source = $stage
    if ($Flatten) {
        $directories = @(Get-ChildItem -LiteralPath $stage -Directory)
        if ($directories.Count -ne 1) { throw "Archive does not have one root directory: $archivePath" }
        $source = $directories[0].FullName
    }
    $resolvedSource = (Resolve-Path -LiteralPath $source).Path
    $resolvedParent = (Resolve-Path -LiteralPath (Split-Path -Parent $Destination)).Path
    if (-not $resolvedSource.StartsWith($downloadRoot + '\') -or
        -not ($resolvedParent -eq $toolRoot -or $resolvedParent.StartsWith($toolRoot + '\'))) {
        throw 'Extraction move is outside the project tool directories.'
    }
    Move-Item -LiteralPath $resolvedSource -Destination $Destination
    if (-not (Test-Path -LiteralPath $required)) { throw "Expected tool file missing: $required" }
    Write-Output "Installed: $required"
}

if ($Phase -eq 'JavaGhidra') {
    $jdk21 = Get-Release 'adoptium/temurin21-binaries'
    Install-Zip (Get-Asset $jdk21 '^OpenJDK21U-jdk_x64_windows_hotspot_.*\.zip$') `
        (Join-Path $toolRoot 'jdk') 'bin\java.exe' $true
    & (Join-Path $toolRoot 'jdk\bin\java.exe') -version
    if ($LASTEXITCODE -ne 0) { throw 'JDK 21 verification failed.' }

    $ghidra = Get-Release 'NationalSecurityAgency/ghidra'
    Install-Zip (Get-Asset $ghidra '^ghidra_.*_PUBLIC_.*\.zip$') `
        (Join-Path $toolRoot 'ghidra') 'support\analyzeHeadless.bat' $true
    $propertiesPath = Join-Path $toolRoot 'ghidra\Ghidra\application.properties'
    $minimum = [int](([regex]::Match((Get-Content -Raw $propertiesPath), '(?m)^application.java.min=(\d+)')).Groups[1].Value)
    if ($minimum -gt 21) {
        $jdkNew = Get-Release "adoptium/temurin$minimum-binaries"
        Install-Zip (Get-Asset $jdkNew "^OpenJDK$($minimum)U-jdk_x64_windows_hotspot_.*\.zip$") `
            (Join-Path $toolRoot "jdk$minimum") 'bin\java.exe' $true
        & (Join-Path $toolRoot "jdk$minimum\bin\java.exe") -version
        if ($LASTEXITCODE -ne 0) { throw "JDK $minimum verification failed." }
    }
    Write-Output "Ghidra $($ghidra.tag_name): requires Java $minimum"
}

if ($Phase -eq 'Debugger') {
    $debugger = Get-Release 'x64dbg/x64dbg'
    Install-Zip (Get-Asset $debugger '^snapshot_.*\.zip$') `
        (Join-Path $toolRoot 'x64dbg') 'release\x32\x32dbg.exe' $false
    $plugin = Get-Release 'duty1g/x64dbg-mcp-server'
    Install-Zip (Get-Asset $plugin '^x64dbg-MCP-Server-.*\.zip$') `
        (Join-Path $toolRoot 'x64dbg-mcp-server') '.' $false
    $pluginRoot = Join-Path $toolRoot 'x64dbg-mcp-server'
    foreach ($entry in @(@('*.dp32','x32'), @('*.dp64','x64'))) {
        $matches = @(Get-ChildItem -LiteralPath $pluginRoot -Recurse -File -Filter $entry[0])
        if ($matches.Count -ne 1) { throw "Expected one $($entry[0]) plugin, found $($matches.Count)." }
        $destination = Join-Path $toolRoot "x64dbg\release\$($entry[1])\plugins"
        New-Item -ItemType Directory -Force $destination | Out-Null
        $installed = Join-Path $destination $matches[0].Name
        if (Test-Path -LiteralPath $installed) {
            if ((Get-FileHash $installed).Hash -ne (Get-FileHash $matches[0].FullName).Hash) {
                throw "Existing plugin differs; preserve and inspect $installed"
            }
        } else { Copy-Item -LiteralPath $matches[0].FullName -Destination $installed }
        Write-Output "Installed plugin: $installed"
    }
}
