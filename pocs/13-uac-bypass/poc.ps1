. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[13] UAC Bypass PoC (detection only — no bypass executed)`n" -ForegroundColor Cyan
& "$PSScriptRoot\check.ps1" | Out-Null
$marker = Write-PocProof -Scenario "13-uac-bypass" -Extra @"
Manual bypass examples (authorised ROE only):
  fodhelper: set HKCU\Software\Classes\ms-settings\shell\open\command (default)=cmd.exe
  sdclt:     hijack exefile\shell\open\command
Document integrity level: whoami /groups | findstr Label
"@
Write-PocResult "Detection complete — $marker" "INFO"
Write-Host "Current integrity:"
whoami /groups | Select-String "Label"