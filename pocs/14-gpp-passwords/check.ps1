. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[14] GPP Password Detection`n" -ForegroundColor Cyan
if (-not $env:USERDNSDOMAIN) {
    Write-PocResult "Host not domain-joined — skip SYSVOL search" "INFO"
    return
}
$sysvol = "\\$($env:USERDNSDOMAIN)\SYSVOL\$($env:USERDNSDOMAIN)\Policies"
if (-not (Test-Path $sysvol)) {
    Write-PocResult "SYSVOL not reachable: $sysvol" "INFO"
    return
}
$hits = Get-ChildItem $sysvol -Recurse -Include *.xml -EA SilentlyContinue |
    Select-String -Pattern "cpassword" -SimpleMatch
if ($hits) {
    foreach ($h in $hits) {
        Write-PocResult "VULN: cpassword in $($h.Path)" "VULN"
    }
    return $hits
}
Write-PocResult "No cpassword in SYSVOL XML (searched $sysvol)" "OK"