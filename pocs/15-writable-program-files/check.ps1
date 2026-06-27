. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[15] Writable Program Files Detection`n" -ForegroundColor Cyan
$found = @()
foreach ($root in @("C:\Program Files", "C:\Program Files (x86)")) {
    if (-not (Test-Path $root)) { continue }
    Get-ChildItem $root -Directory -EA SilentlyContinue | ForEach-Object {
        if (Test-PathWritable $_.FullName) {
            Write-PocResult "VULN: $($_.FullName)" "VULN"
            $found += $_.FullName
        }
    }
}
if (-not $found) { Write-PocResult "No writable Program Files subdirectories" "OK" }
return $found