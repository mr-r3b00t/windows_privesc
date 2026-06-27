. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[07] Insecure File Permissions Detection`n" -ForegroundColor Cyan
$paths = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "C:\Windows\Temp"
)
foreach ($p in $paths) {
    if ((Test-Path $p) -and (Test-PathWritable $p)) {
        Write-PocResult "VULN: Writable — $p" "VULN"
    } else {
        Write-PocResult "OK or N/A — $p" "OK"
    }
}