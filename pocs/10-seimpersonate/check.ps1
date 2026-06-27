. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[10] SeImpersonatePrivilege Detection`n" -ForegroundColor Cyan
$priv = whoami /priv 2>&1 | Out-String
if ($priv -match "SeImpersonatePrivilege\s+SeImpersonatePrivilege\s+Enabled") {
    Write-PocResult "VULN: SeImpersonatePrivilege ENABLED — Potato/PrintSpoofer chain possible" "VULN"
    return $true
}
if ($priv -match "SeAssignPrimaryTokenPrivilege\s+.*Enabled") {
    Write-PocResult "VULN: SeAssignPrimaryTokenPrivilege ENABLED" "VULN"
}
Write-PocResult "SeImpersonate not enabled" "OK"
return $false