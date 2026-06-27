. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[08] Stored Credentials PoC`n" -ForegroundColor Cyan
Write-Host "Lists credential targets only — does NOT dump passwords.`n"
& "$PSScriptRoot\check.ps1" | Out-Null
$marker = Write-PocProof -Scenario "08-stored-credentials" -Extra "Enumerate with: cmdkey /list; runas /savecred if applicable"
Write-PocResult "Marker: $marker" "INFO"
Write-Host "Impact demo: runas /user:DOMAIN\user cmd (if cred stored with /savecred)"