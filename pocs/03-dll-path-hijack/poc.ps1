# PoC: PATH hijack simulation — plants harmless marker in writable PATH dir
. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[03] DLL/PATH Hijack PoC`n" -ForegroundColor Cyan

$writable = & "$PSScriptRoot\check.ps1"
if (-not $writable) { Write-PocResult "No writable PATH for PoC" "OK"; exit 0 }

$dir = $writable[0]
$fake = Join-Path $dir "pentest_hijack_marker.dll.txt"
Set-Content $fake "Simulated DLL hijack marker — not a real DLL"
$marker = Write-PocProof -Scenario "03-dll-path-hijack" -Extra "Planted marker in PATH: $fake"
Write-PocResult "Simulated hijack file: $fake" "VULN"
Write-PocResult "Proof: $marker" "INFO"
Write-Host "Cleanup: Remove-Item '$fake'"