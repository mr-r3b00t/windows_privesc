. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[09] AutoLogon Credentials Detection`n" -ForegroundColor Cyan
$w = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -EA SilentlyContinue
if ($w.AutoAdminLogon -eq 1) {
    Write-PocResult "AutoAdminLogon enabled" "VULN"
    Write-PocResult "User: $($w.DefaultDomainName)\$($w.DefaultUserName)" "INFO"
    if ($w.DefaultPassword) {
        Write-PocResult "VULN: DefaultPassword value present (not displayed)" "VULN"
        return $true
    }
}
Write-PocResult "No cleartext autologon password detected" "OK"
return $false