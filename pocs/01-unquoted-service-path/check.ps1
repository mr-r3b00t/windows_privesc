# Detect unquoted service paths — authorised pentest
. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[01] Unquoted Service Path Detection`n" -ForegroundColor Cyan

$found = @()
Get-CimInstance Win32_Service | ForEach-Object {
    $path = $_.PathName
    if (-not $path -or $path -match '^"' -or $path -notmatch ' ') { return }
    $segments = @()
    $clean = $path -replace '^(.+\.exe)\s+.*$', '$1'
    if ($clean -notmatch '\.exe$') { $clean = ($path -split ' ')[0] }
    $dir = Split-Path $clean -Parent
    $parent = Split-Path $dir -Parent
    $writable = @()
    foreach ($p in @($dir, $parent, (Split-Path $clean))) {
        if ($p -and (Test-PathWritable $p)) { $writable += $p }
    }
    $obj = [PSCustomObject]@{
        Name      = $_.Name
        Path      = $path
        Account   = $_.StartName
        Writable  = ($writable -join "; ")
        Vulnerable = ($writable.Count -gt 0)
    }
    if ($obj.Vulnerable) {
        Write-PocResult "VULN: $($_.Name) — writable: $($obj.Writable)" "VULN"
        $found += $obj
    } else {
        Write-PocResult "CHECK: $($_.Name) — unquoted, manual ACL review needed" "INFO"
    }
}
if (-not $found) { Write-PocResult "No writable unquoted paths auto-detected" "OK" }
return $found