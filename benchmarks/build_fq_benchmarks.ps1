$ErrorActionPreference = 'Stop'
$srcDir = Join-Path $PSScriptRoot 'src'
$outDir = Join-Path $PSScriptRoot 'bin'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw "MSVC Build Tools not found." }
$vcvars32 = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars32.bat'
$vcvars64 = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'

function Invoke-MsvcBuild([string]$VcVars, [string]$BuildCmd) {
    $cmdLine = "call `"$VcVars`" >nul && $BuildCmd"
    & cmd.exe /d /s /c $cmdLine
    if ($LASTEXITCODE -ne 0) {
        throw "MSVC build failed (exit $LASTEXITCODE): $BuildCmd"
    }
}

Write-Host "=== [FQ.02] Building 5,000-func and 10,000-func MSVC x64 benchmarks ==="
Invoke-MsvcBuild $vcvars64 "cl /nologo /O2 /Zi /EHsc /MT /Fe:`"$outDir\many_functions_5000_msvc_x64.exe`" /Fo:`"$outDir\many_5000.obj`" /Fd:`"$outDir\many_functions_5000_msvc_x64.pdb`" `"$srcDir\many_functions_5000.cpp`" /link /DEBUG /PDB:`"$outDir\many_functions_5000_msvc_x64.pdb`" /MAP:`"$outDir\many_functions_5000_msvc_x64.map`""
Invoke-MsvcBuild $vcvars64 "cl /nologo /O2 /Zi /EHsc /MT /Fe:`"$outDir\many_functions_10000_msvc_x64.exe`" /Fo:`"$outDir\many_10000.obj`" /Fd:`"$outDir\many_functions_10000_msvc_x64.pdb`" `"$srcDir\many_functions_10000.cpp`" /link /DEBUG /PDB:`"$outDir\many_functions_10000_msvc_x64.pdb`" /MAP:`"$outDir\many_functions_10000_msvc_x64.map`""

Write-Host "=== [FQ.04] Building Type & Class Recovery benchmarks (x64 RTTI ON/OFF, x86 RTTI ON) ==="
Invoke-MsvcBuild $vcvars64 "cl /nologo /O2 /Zi /EHsc /GR /MT /Fe:`"$outDir\type_class_bench_msvc_x64_rtti_on.exe`" /Fo:`"$outDir\type_class_x64_on.obj`" /Fd:`"$outDir\type_class_bench_msvc_x64_rtti_on.pdb`" `"$srcDir\type_class_bench.cpp`" /link /DEBUG /PDB:`"$outDir\type_class_bench_msvc_x64_rtti_on.pdb`" /MAP:`"$outDir\type_class_bench_msvc_x64_rtti_on.map`""
Invoke-MsvcBuild $vcvars64 "cl /nologo /O2 /Zi /EHsc /GR- /MT /Fe:`"$outDir\type_class_bench_msvc_x64_rtti_off.exe`" /Fo:`"$outDir\type_class_x64_off.obj`" /Fd:`"$outDir\type_class_bench_msvc_x64_rtti_off.pdb`" `"$srcDir\type_class_bench.cpp`" /link /DEBUG /PDB:`"$outDir\type_class_bench_msvc_x64_rtti_off.pdb`" /MAP:`"$outDir\type_class_bench_msvc_x64_rtti_off.map`""
Invoke-MsvcBuild $vcvars32 "cl /nologo /O2 /Zi /EHsc /GR /MT /Fe:`"$outDir\type_class_bench_msvc_x86_rtti_on.exe`" /Fo:`"$outDir\type_class_x86_on.obj`" /Fd:`"$outDir\type_class_bench_msvc_x86_rtti_on.pdb`" `"$srcDir\type_class_bench.cpp`" /link /DEBUG /PDB:`"$outDir\type_class_bench_msvc_x86_rtti_on.pdb`" /MAP:`"$outDir\type_class_bench_msvc_x86_rtti_on.map`""

Write-Host "=== [FQ.05] Building Extended Win32 GUI Architecture benchmarks (x86 & x64) ==="
Invoke-MsvcBuild $vcvars32 "rc /nologo /fo `"$outDir\gui_arch_app_x86.res`" `"$srcDir\gui_arch_app.rc`" && cl /nologo /O2 /Zi /EHsc /GR /MT /Fe:`"$outDir\gui_arch_msvc_x86_release.exe`" /Fo:`"$outDir\gui_arch_x86.obj`" /Fd:`"$outDir\gui_arch_msvc_x86_release.pdb`" `"$srcDir\gui_arch_app.cpp`" `"$outDir\gui_arch_app_x86.res`" user32.lib /link /DEBUG /PDB:`"$outDir\gui_arch_msvc_x86_release.pdb`" /SUBSYSTEM:WINDOWS /MAP:`"$outDir\gui_arch_msvc_x86_release.map`""
Invoke-MsvcBuild $vcvars64 "rc /nologo /fo `"$outDir\gui_arch_app_x64.res`" `"$srcDir\gui_arch_app.rc`" && cl /nologo /O2 /Zi /EHsc /GR /MT /Fe:`"$outDir\gui_arch_msvc_x64_release.exe`" /Fo:`"$outDir\gui_arch_x64.obj`" /Fd:`"$outDir\gui_arch_msvc_x64_release.pdb`" `"$srcDir\gui_arch_app.cpp`" `"$outDir\gui_arch_app_x64.res`" user32.lib /link /DEBUG /PDB:`"$outDir\gui_arch_msvc_x64_release.pdb`" /SUBSYSTEM:WINDOWS /MAP:`"$outDir\gui_arch_msvc_x64_release.map`""

Write-Host "=== [FQ.07] Building Comprehensive Semantic Benchmark (x64 & x86, EXE & DLL) ==="
Invoke-MsvcBuild $vcvars64 "cl /nologo /O2 /Zi /EHsc /GR /MT /Fe:`"$outDir\semantic_bench_msvc_x64.exe`" /Fo:`"$outDir\semantic_x64.obj`" /Fd:`"$outDir\semantic_bench_msvc_x64.pdb`" `"$srcDir\semantic_bench.cpp`" /link /DEBUG /PDB:`"$outDir\semantic_bench_msvc_x64.pdb`" /MAP:`"$outDir\semantic_bench_msvc_x64.map`""
Invoke-MsvcBuild $vcvars32 "cl /nologo /O2 /Zi /EHsc /GR /MT /Fe:`"$outDir\semantic_bench_msvc_x86.exe`" /Fo:`"$outDir\semantic_x86.obj`" /Fd:`"$outDir\semantic_bench_msvc_x86.pdb`" `"$srcDir\semantic_bench.cpp`" /link /DEBUG /PDB:`"$outDir\semantic_bench_msvc_x86.pdb`" /MAP:`"$outDir\semantic_bench_msvc_x86.map`""

Write-Host "=== Smoke-testing all newly compiled FQ fixtures ==="
& "$outDir\many_functions_5000_msvc_x64.exe"
& "$outDir\many_functions_10000_msvc_x64.exe"
& "$outDir\type_class_bench_msvc_x64_rtti_on.exe"
& "$outDir\type_class_bench_msvc_x64_rtti_off.exe"
& "$outDir\type_class_bench_msvc_x86_rtti_on.exe"
& "$outDir\semantic_bench_msvc_x64.exe"
& "$outDir\semantic_bench_msvc_x86.exe"
& "$outDir\gui_arch_msvc_x86_release.exe" --selftest
if ($LASTEXITCODE -ne 0) { throw "gui_arch_x86 selftest failed: $LASTEXITCODE" }
& "$outDir\gui_arch_msvc_x64_release.exe" --selftest
if ($LASTEXITCODE -ne 0) { throw "gui_arch_x64 selftest failed: $LASTEXITCODE" }
Write-Host "=== All FQ Benchmarks Built and Smoke-Tested Successfully ==="
