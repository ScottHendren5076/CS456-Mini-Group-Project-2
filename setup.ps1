# One-command setup + run for Windows (PowerShell):   powershell -ExecutionPolicy Bypass -File .\setup.ps1
# Creates a venv, installs requirements, creates + seeds the SQLite DB, starts http://localhost:8000
param([switch]$Test)
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$py = $null
foreach ($c in @("py", "python", "python3")) {
    if (Get-Command $c -ErrorAction SilentlyContinue) { $py = $c; break }
}
if (-not $py) { Write-Error "Python 3.9+ is required (https://www.python.org/downloads/)"; exit 1 }

Write-Host "==> Creating virtual environment (venv\)"
if (-not (Test-Path "venv")) { & $py -m venv venv; if ($LASTEXITCODE -ne 0) { exit 1 } }
$vpy = Join-Path $PSScriptRoot "venv\Scripts\python.exe"
Write-Host "==> Installing dependencies"
& $vpy -m pip install --quiet --upgrade pip
& $vpy -m pip install --quiet -r requirements.txt
if ($LASTEXITCODE -ne 0) { exit 1 }
Write-Host "==> Creating and seeding database (data\inventory.db)"
& $vpy -m app.seed --reset
if ($LASTEXITCODE -ne 0) { exit 1 }
if ($Test) { & $vpy -m pytest -q; exit $LASTEXITCODE }
Write-Host "==> Starting server at http://localhost:8000"
& $vpy run.py
