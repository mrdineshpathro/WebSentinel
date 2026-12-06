# WebSentinel installer for Windows (PowerShell).
# Usage:  powershell -ExecutionPolicy Bypass -File scripts/install.ps1
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host '==> Checking for Python 3.10+ ...'
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host 'Python not found. Install from https://www.python.org/downloads/ (tick "Add to PATH"), then re-run.' -ForegroundColor Yellow
    exit 1
}
& python --version

Write-Host '==> Installing Python dependencies ...'
& python -m pip install --upgrade pip
& python -m pip install -r requirements.txt

Write-Host '==> Done. Try:  python -m websentinel scan https://example.com'
Write-Host '    (Optional PDF export: pip install weasyprint — or install wkhtmltopdf.)'
