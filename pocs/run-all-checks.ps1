# Run all scenario check scripts — authorised pentest
$ErrorActionPreference = "SilentlyContinue"
$root = $PSScriptRoot
Write-Host "`n=== Running All PrivEsc Checks ===`n" -ForegroundColor Cyan
Get-ChildItem $root -Directory | Where-Object { $_.Name -match '^\d{2}-' } | Sort-Object Name | ForEach-Object {
    $check = Join-Path $_.FullName "check.ps1"
    if (Test-Path $check) {
        Write-Host "`n--- $($_.Name) ---" -ForegroundColor Yellow
        & $check
    }
}
Write-Host "`n=== Complete ===`n" -ForegroundColor Cyan