. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[12] SeDebugPrivilege Detection`n" -ForegroundColor Cyan
$priv = whoami /priv 2>&1 | Out-String
if ($priv -match "SeDebugPrivilege\s+.*Enabled") {
    Write-PocResult "VULN: SeDebugPrivilege ENABLED" "VULN"
    return $true
}
Write-PocResult "SeDebugPrivilege not enabled" "OK"
return $false