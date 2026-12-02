@echo off
setlocal
cd /d "%~dp0.."
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
if not exist "build\static-lzma" mkdir "build\static-lzma"
cl /nologo /EHsc /std:c++17 /O2 /Fo"build\static-lzma\\" /Fe"tools\vmp-unpacker-cpp\static-lzma.exe" scripts\static_lzma_main.cxx tools\vmp-unpacker-cpp\module\decompression.cxx tools\vmp-unpacker-cpp\module\oep.cxx
exit /b %errorlevel%
