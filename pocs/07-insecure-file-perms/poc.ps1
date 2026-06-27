. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[07] Insecure File Permissions PoC`n" -ForegroundColor Cyan
$startup = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
if (Test-PathWritable $startup) {
    $f = Join-Path $startup "privesc_poc_marker.bat.txt"
    Set-Content $f "@echo PoC — rename to .bat for logon test"
    Write-PocResult "VULN: Writable startup — planted $f (safe .txt)" "VULN"
    Write-PocProof -Scenario "07-insecure-file-perms" -Extra "File: $f"
} else {
    Write-PocResult "Startup folder not writable" "OK"
    Write-PocProof -Scenario "07-insecure-file-perms"
}