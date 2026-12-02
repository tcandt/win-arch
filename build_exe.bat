@echo off
setlocal
cd /d "%~dp0"
if not defined WINARCH_DISTPATH set "WINARCH_DISTPATH=dist"
if not defined WINARCH_WORKER_DISTPATH set "WINARCH_WORKER_DISTPATH=tools"

if not exist ".venv\Scripts\python.exe" (
    where py >nul 2>&1
    if errorlevel 1 (
        python -m venv .venv
    ) else (
        py -3 -m venv .venv
    )
    if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 'Python 3.11+ is required.')"
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -m pip install -e ".[build,analysis]"
if errorlevel 1 exit /b 1

".venv\Scripts\python.exe" scripts\sync_boundary_script.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --noupx --onefile --name winarch-mcp --distpath "%WINARCH_DISTPATH%" --paths src --collect-data winarch_mcp --collect-all frida --collect-all z3 --copy-metadata z3-solver --exclude-module unicorn --exclude-module capstone --copy-metadata unicorn --copy-metadata capstone --copy-metadata psutil --copy-metadata fastmcp --copy-metadata pefile --copy-metadata pyyaml --copy-metadata httpx --copy-metadata click --copy-metadata rich src\winarch_mcp\__main__.py
if errorlevel 1 exit /b 1

if not exist "%WINARCH_DISTPATH%\skills" mkdir "%WINARCH_DISTPATH%\skills"
if not exist "%WINARCH_DISTPATH%\rules" mkdir "%WINARCH_DISTPATH%\rules"
if not exist "%WINARCH_DISTPATH%\tools" mkdir "%WINARCH_DISTPATH%\tools"
copy /Y "config.yaml" "%WINARCH_DISTPATH%\config.yaml" >nul
if errorlevel 1 exit /b 1
xcopy /E /I /Y "skills" "%WINARCH_DISTPATH%\skills" >nul
if errorlevel 1 exit /b 1
xcopy /E /I /Y "rules" "%WINARCH_DISTPATH%\rules" >nul
if errorlevel 1 exit /b 1
if "%WINARCH_BUILD_LEGACY_CAPTURE%"=="1" (
    ".venv\Scripts\python.exe" -m PyInstaller --noconfirm --noupx --onefile --name winarch-capture --paths src --distpath "%WINARCH_WORKER_DISTPATH%" --collect-data winarch_mcp --collect-all frida scripts\sandbox_worker.py
    if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --noupx --onefile --name winarch-emulator --paths src --distpath "%WINARCH_WORKER_DISTPATH%" --collect-all unicorn --collect-all capstone scripts\emulation_worker.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" scripts\configure_emulator_build.py "%WINARCH_WORKER_DISTPATH%\winarch-emulator.exe"
if errorlevel 1 exit /b 1
echo Built dist\winarch-mcp.exe with external config, skills, and tools folders.
exit /b 0

