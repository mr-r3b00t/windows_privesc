. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[08] Stored Credentials Detection`n" -ForegroundColor Cyan
$out = cmdkey /list 2>&1 | Out-String
if ($out -match "Target:") {
    $targets = [regex]::Matches($out, "Target: (.+)")
    foreach ($m in $targets) {
        Write-PocResult "CRED: $($m.Groups[1].Value)" "VULN"
    }
} else { Write-PocResult "No cmdkey entries" "OK" }
try {
    [void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]
    $vault = New-Object Windows.Security.Credentials.PasswordVault
    $vault.RetrieveAll() | ForEach-Object {
        Write-PocResult "Vault: $($_.Resource) / $($_.UserName)" "INFO"
    }
} catch {}