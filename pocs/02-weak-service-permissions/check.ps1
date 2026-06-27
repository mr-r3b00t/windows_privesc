# Detect weak service permissions — authorised pentest
. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[02] Weak Service Permissions Detection`n" -ForegroundColor Cyan

$found = @()
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object {
    $name = $_.PSChildName
    try {
        $acl = Get-Acl $_.PSPath
        foreach ($rule in $acl.Access) {
            $id = $rule.IdentityReference.Value
            if ($id -notmatch "$env:USERNAME|Users|Everyone|Authenticated Users") { continue }
            if ($rule.AccessControlType -ne "Allow") { continue }
            if ($rule.RegistryRights -notmatch "WriteKey|CreateSubKey|TakeOwnership|ChangePermissions|FullControl") { continue }
            $svc = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
            Write-PocResult "VULN: Service '$name' — $id has $($rule.RegistryRights) — runs as $($svc.StartName)" "VULN"
            $found += [PSCustomObject]@{ Service = $name; Identity = $id; Rights = $rule.RegistryRights; Account = $svc.StartName }
        }
    } catch {}
}
if (-not $found) { Write-PocResult "No weak service ACLs detected for current user" "OK" }
return $found