@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "ROOT_DIR=%~dp0"
set "INSTALLER=%ROOT_DIR%tools\install.py"

title skill-gatekeeper - One-Click Installer

if not exist "%INSTALLER%" (
    echo [ERROR] Could not find "%INSTALLER%".
    echo Please extract the full archive before running this launcher.
    pause
    exit /b 1
)

set "PY_BIN="
set "PY_ARGS="

where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "PY_BIN=py"
        set "PY_ARGS=-3"
    )
)

if not defined PY_BIN (
    where python >nul 2>&1
    if not errorlevel 1 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
        if not errorlevel 1 (
            set "PY_BIN=python"
        )
    )
)

if not defined PY_BIN (
    where python3 >nul 2>&1
    if not errorlevel 1 (
        python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
        if not errorlevel 1 (
            set "PY_BIN=python3"
        )
    )
)

if not defined PY_BIN (
    echo ============================================================
    echo   Python 3.8+ is required to run skill-gatekeeper
    echo ============================================================
    echo.
    echo Install Python 3 easily using either option:
    echo   1. Run in PowerShell / Terminal:
    echo        winget install -e --id Python.Python.3.12
    echo   2. Or download from https://www.python.org/downloads/
    echo      ^(Check "Add python.exe to PATH" during setup^)
    echo.
    echo After installing Python 3, double-click this file again.
    echo.
    pause
    exit /b 1
)

if "%~1"=="" (
    "%PY_BIN%" %PY_ARGS% "%INSTALLER%" --interactive
) else (
    "%PY_BIN%" %PY_ARGS% "%INSTALLER%" %*
)
set "RC=%ERRORLEVEL%"

if "%~1"=="" (
    echo.
    pause
)
exit /b %RC%
