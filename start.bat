@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating WinArch-MCP virtual environment... 1>&2
    where py >nul 2>&1
    if errorlevel 1 (
        python -m venv .venv 1>&2
    ) else (
        py -3 -m venv .venv 1>&2
    )
    if errorlevel 1 exit /b 1
)

".venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 'Python 3.11+ is required.')" 1>&2
if errorlevel 1 exit /b 1

".venv\Scripts\python.exe" -c "import winarch_mcp, fastmcp, pefile, yaml, httpx, click, rich" >nul 2>&1
if errorlevel 1 (
    ".venv\Scripts\python.exe" -m pip install -e . 1>&2
    if errorlevel 1 exit /b 1
)

if /I "%~1"=="serve" goto cli
if /I "%~1"=="check" goto cli
if /I "%~1"=="setup" goto cli
if /I "%~1"=="version" goto cli
if /I "%~1"=="--version" goto cli
if /I "%~1"=="--config" goto cli
".venv\Scripts\python.exe" -m winarch_mcp.cli serve %*
exit /b %errorlevel%

:cli
".venv\Scripts\python.exe" -m winarch_mcp.cli %*
exit /b %errorlevel%

