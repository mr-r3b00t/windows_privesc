# PoC: Simulates unquoted service path planting (marker only) — authorised pentest
param([string]$TargetDir = $env:TEMP)
. "$PSScriptRoot\..\_common.ps1"

Write-Host "`n[01] Unquoted Service Path PoC (simulation)`n" -ForegroundColor Cyan
Write-Host "This PoC writes a marker file simulating where an attacker would plant an exe."
Write-Host "It does NOT modify services or restart them.`n"

if (-not (Test-PathWritable $TargetDir)) {
    Write-PocResult "Target directory not writable: $TargetDir" "INFO"
    $TargetDir = $env:TEMP
}

$simulated = Join-Path $TargetDir "Corp.exe.simulated"
$marker = Write-PocProof -Scenario "01-unquoted-service-path" -Extra "Simulated planted binary: $simulated"
Set-Content $simulated "# Simulated unquoted path binary — not executable payload`nCreated: $(Get-Date)"

Write-PocResult "Marker written: $marker" "VULN"
Write-PocResult "Simulated binary location: $simulated" "INFO"
Write-Host "`nReal exploit: place exe at unquoted path segment, restart service (with client approval)."