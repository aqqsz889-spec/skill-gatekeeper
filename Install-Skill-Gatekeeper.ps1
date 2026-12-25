#Requires -Version 5.1
<#
.SYNOPSIS
  One-click PowerShell installer launcher for skill-gatekeeper on Windows.
#>
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ForwardArgs
)

$ErrorActionPreference = "Stop"
[Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Installer = Join-Path $RootDir "tools\install.py"

if (-not (Test-Path $Installer)) {
    Write-Host "[ERROR] Could not find $Installer. Extract the entire archive first." -ForegroundColor Red
    if (-not $ForwardArgs) { Read-Host "Press Enter to exit" }
    exit 1
}

function Find-Python3 {
    $candidates = @(
        @{ Exe = "py";      Args = @("-3") },
        @{ Exe = "python";  Args = @() },
        @{ Exe = "python3"; Args = @() }
    )
    foreach ($c in $candidates) {
        if (Get-Command $c.Exe -ErrorAction SilentlyContinue) {
            try {
                & $c.Exe @($c.Args) -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    return $c
                }
            } catch {
                continue
            }
        }
    }
    return $null
}

$py = Find-Python3
if ($null -eq $py) {
    Write-Host "============================================================" -ForegroundColor Yellow
    Write-Host "  Python 3.8+ is required to run skill-gatekeeper" -ForegroundColor Yellow
    Write-Host "============================================================" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Install Python 3 with: winget install -e --id Python.Python.3.12"
    Write-Host "Or download from:      https://www.python.org/downloads/ (check 'Add python.exe to PATH')"
    Write-Host ""
    if (-not $ForwardArgs) { Read-Host "Press Enter to exit" }
    exit 1
}

if ($ForwardArgs -and $ForwardArgs.Count -gt 0) {
    & $py.Exe @($py.Args) $Installer @ForwardArgs
    exit $LASTEXITCODE
} else {
    & $py.Exe @($py.Args) $Installer --interactive
    $rc = $LASTEXITCODE
    Write-Host ""
    Read-Host "Press Enter to close"
    exit $rc
}
