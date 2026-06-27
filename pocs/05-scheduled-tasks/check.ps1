. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[05] Scheduled Tasks Detection`n" -ForegroundColor Cyan
$tasks = schtasks /query /fo CSV /v 2>$null | ConvertFrom-Csv
$found = @()
foreach ($t in $tasks) {
    if ($t.'Run As User' -match 'SYSTEM|AUTHORI' -and $t.'Task To Run') {
        $taskFile = Join-Path "$env:WINDIR\System32\Tasks" ($t.'TaskName' -replace '\\','\')
        if (Test-Path (Split-Path $taskFile -Parent) -and (Test-PathWritable (Split-Path $taskFile -Parent))) {
            Write-PocResult "VULN: Writable task folder — $($t.'TaskName')" "VULN"
            $found += $t.'TaskName'
        }
    }
}
if (-not $found) {
    Write-PocResult "No writable SYSTEM task directories auto-detected — manual schtasks /query /fo LIST /v" "INFO"
}
return $found