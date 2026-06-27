. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[06] Registry Autorun PoC`n" -ForegroundColor Cyan
$pocBat = Join-Path $env:TEMP "privesc_autorun_poc.bat"
@"
@echo off
if not exist C:\ProgramData\PrivEscPOC mkdir C:\ProgramData\PrivEscPOC
echo Autorun PoC executed >> C:\ProgramData\PrivEscPOC\proof.txt
"@ | Set-Content $pocBat -Encoding ASCII

try {
    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "PrivEscPOC" -Value $pocBat -ErrorAction Stop
    Write-PocResult "VULN: HKCU Run key writable — test value 'PrivEscPOC' added" "VULN"
    Write-Host "Cleanup: Remove-ItemProperty HKCU:\...\Run -Name PrivEscPOC"
    Write-PocProof -Scenario "06-registry-autorun" -Extra "HKCU Run value added: $pocBat"
} catch {
    Write-PocResult "HKCU Run key not writable: $_" "OK"
    Write-PocProof -Scenario "06-registry-autorun" -Extra "Not writable — $($_.Exception.Message)"
}