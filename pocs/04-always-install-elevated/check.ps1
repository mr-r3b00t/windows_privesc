. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[04] AlwaysInstallElevated Detection`n" -ForegroundColor Cyan
$lm = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -EA SilentlyContinue
$cu = Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -EA SilentlyContinue
$lmOk = ($lm.AlwaysInstallElevated -eq 1)
$cuOk = ($cu.AlwaysInstallElevated -eq 1)
if ($lmOk -and $cuOk) {
    Write-PocResult "VULN: AlwaysInstallElevated enabled in HKLM and HKCU" "VULN"
    return $true
}
Write-PocResult "HKLM=$($lm.AlwaysInstallElevated) HKCU=$($cu.AlwaysInstallElevated) — not exploitable" "OK"
return $false