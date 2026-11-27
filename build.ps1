# Build a single GprzSS.exe with PyInstaller.
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = "Stop"

Write-Host "GprzSS build" -ForegroundColor Green

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python is not on PATH. Install Python 3.10 or newer first."
}

python -m pip install --upgrade pyinstaller

python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --name GprzSS `
    --add-data "ui;ui" `
    --add-data "data;data" `
    --hidden-import modules `
    --hidden-import modules.memory `
    --hidden-import modules.prefetch `
    --hidden-import modules.amcache `
    --hidden-import modules.bam `
    --hidden-import modules.usn `
    --hidden-import modules.browsers `
    --hidden-import modules.files `
    --hidden-import modules.services `
    --hidden-import modules.accounts `
    --hidden-import modules.mods `
    --hidden-import modules.processes `
    --hidden-import modules.system `
    gprzss.py

Write-Host ""
Write-Host "Built dist\GprzSS.exe" -ForegroundColor Green
Write-Host "Right click it, choose Run as administrator, or make a shortcut with that flag set."
