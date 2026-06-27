. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[09] AutoLogon PoC`n" -ForegroundColor Cyan
if (& "$PSScriptRoot\check.ps1") {
    $w = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    $marker = Write-PocProof -Scenario "09-autologon-creds" -Extra "Account: $($w.DefaultDomainName)\$($w.DefaultUserName)`nPassword: [REDACTED — present in registry]"
    Write-PocResult "VULN: Credentials recoverable from registry — proof at $marker" "VULN"
} else {
    Write-PocResult "Not vulnerable" "OK"
}