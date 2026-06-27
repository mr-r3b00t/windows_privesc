. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[06] Registry Autorun Detection`n" -ForegroundColor Cyan
$keys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($k in $keys) {
    try {
        $acl = Get-Acl $k
        foreach ($r in $acl.Access) {
            if ($r.IdentityReference -match "$env:USERNAME|Users" -and $r.RegistryRights -match "SetValue|WriteKey|FullControl") {
                Write-PocResult "VULN: Writable autorun key $k for $($r.IdentityReference)" "VULN"
            }
        }
        Get-ItemProperty $k | Get-Member -MemberType NoteProperty |
            Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                $n = $_.Name; $v = (Get-ItemProperty $k).$n
                Write-PocResult "Autorun: $k\$n = $v" "INFO"
            }
    } catch {}
}