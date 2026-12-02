param([string]$FridaVersion = '17.29.0', [switch]$Resume)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$destination = Join-Path $root 'tools\python-embed-x86'
$downloads = Join-Path $root 'build\python-embed-x86'
$hostPython = Join-Path $root '.venv\Scripts\python.exe'
if ((Test-Path -LiteralPath (Join-Path $destination 'python.exe')) -and -not $Resume) {
    throw 'Embedded runtime already exists; preserve it and inspect install-manifest.json before replacing it.'
}
New-Item -ItemType Directory -Force -Path $downloads | Out-Null
$index = (Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/' -UseBasicParsing).Content
$versions = @([regex]::Matches($index, 'href="(3\.13\.\d+)/"') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object { [version]$_ } -Descending -Unique)
$selected = $null
foreach ($version in $versions) {
    $url = "https://www.python.org/ftp/python/$version/python-$version-embed-win32.zip"
    try {
        Invoke-WebRequest -Uri $url -Method Head -UseBasicParsing | Out-Null
        $selected = @{version=$version; url=$url}
        break
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -ne 404) { throw }
    }
}
if (-not $selected) { throw 'No official Python 3.13 win32 embeddable archive found.' }
$archive = Join-Path $downloads "python-$($selected.version)-embed-win32.zip"
Invoke-WebRequest -Uri $selected.url -OutFile $archive -UseBasicParsing
if (-not (Test-Path -LiteralPath (Join-Path $destination 'python.exe'))) {
    Expand-Archive -LiteralPath $archive -DestinationPath $destination -Force
} else {
    $actual = & (Join-Path $destination 'python.exe') -c 'import platform; print(platform.python_version())'
    if ($LASTEXITCODE -ne 0 -or $actual.Trim() -ne $selected.version) {
        throw 'Existing runtime differs from the selected official version; preserved.'
    }
}
$signatures = @(foreach ($name in @('python.exe','pythonw.exe','python313.dll')) {
    $file = Join-Path $destination $name
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
        throw "PSF signature verification failed for $name : $($signature.Status)"
    }
    @{file=$name; status=[string]$signature.Status; signer=$signature.SignerCertificate.Subject;
      sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()}
})
$wheelDirectory = Join-Path $downloads 'wheels'
New-Item -ItemType Directory -Force -Path $wheelDirectory | Out-Null
& $hostPython -m pip download --only-binary=:all: --platform win32 --implementation cp `
    --python-version 313 --abi cp313 --abi abi3 --dest $wheelDirectory `
    "frida==$FridaVersion" 'psutil==7.1.1' 'PyYAML==6.0.4'
if ($LASTEXITCODE -ne 0) { throw 'Downloading compatible win32 wheels failed.' }
$sitePackages = Join-Path $destination 'Lib\site-packages'
$wheels = @(Get-ChildItem -LiteralPath $wheelDirectory -Filter '*.whl' -File)
& $hostPython -m pip install --no-index --no-deps --no-compile --only-binary=:all: `
    --platform win32 --implementation cp --python-version 313 --abi cp313 --abi abi3 `
    --target $sitePackages @($wheels.FullName)
if ($LASTEXITCODE -ne 0) { throw 'Installing embedded runtime dependencies failed.' }
# _pth retains isolated resolution; no ambient host site-packages or pip bootstrap.
@('python313.zip','.', 'Lib\site-packages','..\guest-python') |
    Set-Content -LiteralPath (Join-Path $destination 'python313._pth') -Encoding ascii
$manifest = [ordered]@{
    source=$selected.url; python_version=$selected.version; architecture='win32';
    archive_sha256=(Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant();
    signatures=$signatures;
    wheels=@($wheels | ForEach-Object {
        @{file=$_.Name; sha256=(Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant()}
    });
    native_dependencies=@(Get-ChildItem -LiteralPath $sitePackages -Filter '*.pyd' -Recurse -File |
        ForEach-Object {
            $sig=Get-AuthenticodeSignature -LiteralPath $_.FullName
            @{file=$_.FullName.Substring($destination.Length + 1); status=[string]$sig.Status;
              signer=if($sig.SignerCertificate){$sig.SignerCertificate.Subject}else{$null}}
        });
    policy_note='PSF signatures apply to Python components; Frida/psutil native modules require separate policy acceptance.'
}
$manifest | ConvertTo-Json -Depth 8 |
    Set-Content -LiteralPath (Join-Path $destination 'install-manifest.json') -Encoding utf8
& (Join-Path $destination 'python.exe') -c "import sys,struct,frida,psutil,yaml; assert struct.calcsize('P')==4; print(sys.version); print('frida',frida.__version__,'psutil',psutil.__version__)"
if ($LASTEXITCODE -ne 0) { throw 'Embedded x86 runtime import self-test failed.' }
$manifest | ConvertTo-Json -Depth 8
