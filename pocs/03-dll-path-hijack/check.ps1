# Detect DLL/PATH hijack opportunities — authorised pentest
. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[03] DLL / PATH Hijack Detection`n" -ForegroundColor Cyan

$writable = $env:PATH -split ';' | Where-Object { $_ -and (Test-Path $_) -and (Test-PathWritable $_) }
foreach ($p in $writable) { Write-PocResult "VULN: Writable PATH — $p" "VULN" }

$targets = @(
    "$env:WINDIR\System32\wlbsctrl.dll",
    "$env:WINDIR\System32\WptsExtensions.dll"
)
foreach ($t in $targets) {
    $dir = Split-Path $t -Parent
    if (-not (Test-Path $t) -and (Test-PathWritable $dir)) {
        Write-PocResult "VULN: Missing DLL may be plantable — $t" "VULN"
    }
}

if (-not $writable) { Write-PocResult "No writable PATH entries found" "OK" }
return $writable