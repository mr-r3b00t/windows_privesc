. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[10] SeImpersonate PoC (prerequisite validation)`n" -ForegroundColor Cyan
if (& "$PSScriptRoot\check.ps1") {
    $marker = Write-PocProof -Scenario "10-seimpersonate" -Extra @"
Exploit chain (use authorised tools per ROE):
  1. PrintSpoofer.exe -i -c cmd.exe   (Win10 1809+)
  2. RoguePotato / JuicyPotato (legacy)
  3. GodPotato (modern alternative)
Prerequisite confirmed — full exploit requires external binary.
"@
    Write-PocResult "Exploitable prerequisite confirmed — $marker" "VULN"
} else {
    Write-PocResult "Privilege not present" "OK"
}