. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[13] UAC Bypass Vector Detection`n" -ForegroundColor Cyan
$admin = whoami /groups 2>&1 | Out-String
if ($admin -notmatch "S-1-5-32-544") {
    Write-PocResult "User not in Administrators — UAC bypass N/A" "OK"
    return
}
$vectors = @(
    @{ Name = "fodhelper"; Path = "HKCU:\Software\Classes\ms-settings\shell\open\command" },
    @{ Name = "eventvwr"; Path = "HKCU:\Software\Classes\mscfile\shell\open\command" }
)
foreach ($v in $vectors) {
    if (Test-Path $v.Path) {
        Write-PocResult "VULN: Existing hijack key — $($v.Name)" "VULN"
    } else {
        Write-PocResult "Vector $($v.Name) — key absent (may still be exploitable if writable)" "INFO"
    }
}
$elevate = Get-ChildItem "$env:WINDIR\System32\*.exe" -EA SilentlyContinue | Select-Object -First 5
Write-PocResult "User is filtered admin — test fodhelper/sdclt/com auto-elevate per ROE" "INFO"