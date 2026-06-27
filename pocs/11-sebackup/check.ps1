. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[11] SeBackupPrivilege Detection`n" -ForegroundColor Cyan
$priv = whoami /priv 2>&1 | Out-String
$groups = whoami /groups 2>&1 | Out-String
if ($priv -match "SeBackupPrivilege\s+.*Enabled" -or $groups -match "Backup Operators") {
    Write-PocResult "VULN: SeBackupPrivilege or Backup Operators membership" "VULN"
    return $true
}
Write-PocResult "SeBackupPrivilege not enabled" "OK"
return $false