$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$srcDir = Join-Path $PSScriptRoot 'src'
$outDir = Join-Path $PSScriptRoot 'bin'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = $null
if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
}
if (-not $vsPath) {
    throw "MSVC Build Tools not found via vswhere."
}

$vcvars32 = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars32.bat'
$vcvars64 = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'

function Invoke-MsvcBuild([string]$VcVars, [string]$BuildCmd) {
    $cmdLine = "call `"$VcVars`" >nul && $BuildCmd"
    & cmd.exe /d /s /c $cmdLine
    if ($LASTEXITCODE -ne 0) {
        throw "MSVC build failed (exit $LASTEXITCODE): $BuildCmd"
    }
}

Write-Host "=== Building MSVC x86 Release (PE32) ==="
Invoke-MsvcBuild $vcvars32 "cl /nologo /O2 /EHsc /GR /MT /Fe:`"$outDir\native_core_msvc_x86_release.exe`" /Fo:`"$outDir\native_core_x86_rel.obj`" `"$srcDir\native_core.cpp`" /link /MAP:`"$outDir\native_core_msvc_x86_release.map`""

Write-Host "=== Building MSVC x86 Debug (PE32) ==="
Invoke-MsvcBuild $vcvars32 "cl /nologo /Od /Zi /EHsc /GR /MTd /Fe:`"$outDir\native_core_msvc_x86_debug.exe`" /Fo:`"$outDir\native_core_x86_dbg.obj`" /Fd:`"$outDir\native_core_msvc_x86_debug.pdb`" `"$srcDir\native_core.cpp`" /link /MAP:`"$outDir\native_core_msvc_x86_debug.map`""

Write-Host "=== Building MSVC x64 Release (PE64) ==="
Invoke-MsvcBuild $vcvars64 "cl /nologo /O2 /EHsc /GR /MT /Fe:`"$outDir\native_core_msvc_x64_release.exe`" /Fo:`"$outDir\native_core_x64_rel.obj`" `"$srcDir\native_core.cpp`" /link /MAP:`"$outDir\native_core_msvc_x64_release.map`""

Write-Host "=== Building MSVC x86 Release GUI Dialog C++ (PE32 + RC + RTTI) ==="
Invoke-MsvcBuild $vcvars32 "rc /nologo /fo `"$outDir\gui_dialog_app.res`" `"$srcDir\gui_dialog_app.rc`" && cl /nologo /O2 /EHsc /GR /MT /Fe:`"$outDir\gui_dialog_msvc_x86_release.exe`" /Fo:`"$outDir\gui_dialog_x86.obj`" `"$srcDir\gui_dialog_app.cpp`" `"$outDir\gui_dialog_app.res`" user32.lib /link /SUBSYSTEM:WINDOWS /MAP:`"$outDir\gui_dialog_msvc_x86_release.map`""

Write-Host "=== Building Clang/LLVM-MinGW x64 Release (PE64) ==="
if (Get-Command clang++ -ErrorAction SilentlyContinue) {
    & clang++ -O2 -o "$outDir\native_core_clang_x64_release.exe" "$srcDir\native_core.cpp" "-Wl,-Map=$outDir\native_core_clang_x64_release.map"
    if ($LASTEXITCODE -ne 0) { throw "clang++ build failed." }
}

Write-Host "=== Smoke-testing compiled benchmark executables ==="
& "$outDir\native_core_msvc_x86_release.exe"
& "$outDir\native_core_msvc_x64_release.exe"
& "$outDir\gui_dialog_msvc_x86_release.exe" --selftest
Write-Host "GUI_SELFTEST_EXIT=$LASTEXITCODE"
Write-Host "=== All Win-Arch 3.1 Benchmarks Built Successfully ==="
