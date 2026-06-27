. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[05] Scheduled Task PoC`n" -ForegroundColor Cyan
$vuln = & "$PSScriptRoot\check.ps1"
$marker = Write-PocProof -Scenario "05-scheduled-tasks" -Extra "Writable tasks: $($vuln -join ', ')"
if ($vuln) {
    Write-PocResult "Exploit pattern: schtasks /change /tn `"TASK`" /tr `"C:\path\poc.bat`"" "VULN"
} else {
    Write-PocResult "Create test task as admin to validate monitoring" "INFO"
}
Write-PocResult "Marker: $marker" "INFO"