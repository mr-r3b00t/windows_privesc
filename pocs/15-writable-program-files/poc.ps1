. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[15] Writable Program Files PoC`n" -ForegroundColor Cyan
$dirs = & "$PSScriptRoot\check.ps1"
if (-not $dirs) { exit 0 }
$target = $dirs[0]
$markerFile = Join-Path $target "privesc_tamper_marker.txt"
Set-Content $markerFile "Simulated binary tamper — authorised pentest marker"
$proof = Write-PocProof -Scenario "15-writable-program-files" -Extra "Tamper marker: $markerFile"
Write-PocResult "VULN: Planted marker in $markerFile" "VULN"
Write-Host "Cleanup: Remove-Item '$markerFile'"
Write-PocResult "Proof: $proof" "INFO"