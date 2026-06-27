<#
.SYNOPSIS
    Windows 10/11 privilege escalation enumeration script for authorised penetration tests.
.DESCRIPTION
    Runs 20+ checks and outputs findings with severity ratings.
.PARAMETER OutputFile
    Optional path to save report.
.PARAMETER Quiet
    Suppress console colour output.
#>
[CmdletBinding()]
param(
    [string]$OutputFile = "",
    [switch]$Quiet
)

$ErrorActionPreference = "SilentlyContinue"
$Script:Findings = @()
$Script:MarkerBase = "C:\ProgramData\PrivEscPOC"

function Write-Finding {
    param(
        [string]$Category,
        [ValidateSet("HIGH","MEDIUM","LOW","INFO")]
        [string]$Severity,
        [string]$Title,
        [string]$Detail,
        [string]$Remediation = ""
    )
    $obj = [PSCustomObject]@{
        Severity    = $Severity
        Category    = $Category
        Title       = $Title
        Detail      = $Detail
        Remediation = $Remediation
        Timestamp   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    }
    $Script:Findings += $obj

    if (-not $Quiet) {
        $colour = switch ($Severity) {
            "HIGH"   { "Red" }
            "MEDIUM" { "Yellow" }
            "LOW"    { "Cyan" }
            default  { "Gray" }
        }
        Write-Host "[$Severity] $Title" -ForegroundColor $colour
        if ($Detail) { Write-Host "  $Detail" -ForegroundColor DarkGray }
    }
}

function Test-PathWritable {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $false }
    try {
        $testFile = Join-Path $Path ".__privesc_write_$(Get-Random)"
        [IO.File]::WriteAllText($testFile, "test")
        Remove-Item $testFile -Force
        return $true
    } catch { return $false }
}

function Get-CurrentUserSid {
    try {
        return ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    } catch { return $null }
}

function Test-RegistryKeyReadable {
    param([string]$Path)
    try { Get-Item $Path -ErrorAction Stop | Out-Null; return $true } catch { return $false }
}

# --- Banner ---
Write-Host ""
Write-Host "=== Windows Privilege Escalation Checker ===" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME | User: $env:USERNAME | Date: $(Get-Date)" -ForegroundColor Gray
Write-Host ""

# --- Context ---
$os = Get-CimInstance Win32_OperatingSystem
Write-Finding -Category "Context" -Severity "INFO" -Title "OS Version" `
    -Detail "$($os.Caption) Build $($os.BuildNumber) $($os.OSArchitecture)"

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Finding -Category "Context" -Severity "INFO" -Title "Elevation Status" `
    -Detail $(if ($isAdmin) { "Running elevated (Administrator)" } else { "Not elevated — privesc checks relevant" })

$groups = whoami /groups 2>$null
if ($groups -match "S-1-5-32-544") {
    Write-Finding -Category "Context" -Severity "MEDIUM" -Title "User in Administrators group (UAC filtered?)" `
        -Detail "whoami /groups shows Administrators SID. Check UAC bypass vectors." `
        -Remediation "Ensure UAC at highest; audit auto-elevate binaries."
}

# --- 01 Unquoted Service Paths ---
Get-CimInstance Win32_Service | ForEach-Object {
    $path = $_.PathName
    if (-not $path) { return }
    if ($path -match '^"') { return }
    if ($path -notmatch ' ') { return }
    $exe = ($path -split ' ')[0]
    if ($exe -match '\.exe$' -and (Test-PathWritable (Split-Path $exe -Parent))) {
        Write-Finding -Category "Services" -Severity "HIGH" -Title "Unquoted service path (writable segment)" `
            -Detail "Service: $($_.Name) | Path: $path | Account: $($_.StartName)" `
            -Remediation "Quote path; restrict directory ACLs. PoC: pocs/01-unquoted-service-path"
    } elseif ($exe -match '\.exe$') {
        Write-Finding -Category "Services" -Severity "MEDIUM" -Title "Unquoted service path" `
            -Detail "Service: $($_.Name) | Path: $path — verify write access on path segments manually."
    }
}

# --- 02 Weak Service Registry ACLs (simplified) ---
$serviceKeys = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue
foreach ($key in $serviceKeys) {
    try {
        $acl = Get-Acl $key.PSPath -ErrorAction Stop
        foreach ($rule in $acl.Access) {
            $identity = $rule.IdentityReference.Value
            if ($identity -match $env:USERNAME -or $identity -eq "BUILTIN\Users" -or $identity -eq "Everyone") {
                if ($rule.AccessControlType -eq "Allow" -and
                    ($rule.RegistryRights -match "WriteKey|CreateSubKey|TakeOwnership|ChangePermissions|FullControl")) {
                    $svcName = $key.PSChildName
                    $svc = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
                    if ($svc -and $svc.StartName -match "LocalSystem|NT AUTHORITY\\SYSTEM") {
                        Write-Finding -Category "Services" -Severity "HIGH" -Title "Weak service registry ACL (SYSTEM service)" `
                            -Detail "Service: $svcName | Identity: $identity | Rights: $($rule.RegistryRights)" `
                            -Remediation "Harden service key SDDL. PoC: pocs/02-weak-service-permissions"
                    }
                }
            }
        }
    } catch {}
}

# --- 03 PATH / DLL hijack ---
$env:PATH -split ';' | Where-Object { $_ -and (Test-Path $_) } | ForEach-Object {
    if (Test-PathWritable $_) {
        Write-Finding -Category "PATH" -Severity "HIGH" -Title "Writable PATH entry" `
            -Detail "Path: $_" `
            -Remediation "Remove from PATH or restrict ACLs. PoC: pocs/03-dll-path-hijack"
    }
}

# --- 04 AlwaysInstallElevated ---
$lm = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue
$cu = Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue
if (($lm.AlwaysInstallElevated -eq 1) -and ($cu.AlwaysInstallElevated -eq 1)) {
    Write-Finding -Category "Registry" -Severity "HIGH" -Title "AlwaysInstallElevated enabled (HKLM + HKCU)" `
        -Detail "MSI packages install elevated for current user." `
        -Remediation "Remove AlwaysInstallElevated registry values. PoC: pocs/04-always-install-elevated"
}

# --- 05 Scheduled Tasks ---
$taskPath = "$env:WINDIR\System32\Tasks"
if (Test-Path $taskPath) {
    Get-ChildItem $taskPath -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        if (Test-PathWritable $_.DirectoryName) {
            Write-Finding -Category "ScheduledTasks" -Severity "HIGH" -Title "Writable scheduled task directory" `
                -Detail "Task file: $($_.FullName)" `
                -Remediation "Fix ACLs on Tasks folder. PoC: pocs/05-scheduled-tasks"
        }
    }
}

# --- 06 Registry Autorun ---
$autorunKeys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($keyPath in $autorunKeys) {
    if (-not (Test-RegistryKeyReadable $keyPath)) { continue }
    try {
        $acl = Get-Acl $keyPath
        foreach ($rule in $acl.Access) {
            if (($rule.IdentityReference -match $env:USERNAME|"Users|Everyone") -and
                $rule.AccessControlType -eq "Allow" -and
                $rule.RegistryRights -match "SetValue|WriteKey|FullControl") {
                Write-Finding -Category "Registry" -Severity "MEDIUM" -Title "Writable autorun registry key" `
                    -Detail "Key: $keyPath | Identity: $($rule.IdentityReference)" `
                    -Remediation "Restrict write access. PoC: pocs/06-registry-autorun"
            }
        }
        Get-ItemProperty $keyPath -ErrorAction SilentlyContinue | Get-Member -MemberType NoteProperty |
            Where-Object { $_.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider") } |
            ForEach-Object {
                $val = (Get-ItemProperty $keyPath).($_.Name)
                Write-Finding -Category "Registry" -Severity "INFO" -Title "Autorun entry" `
                    -Detail "$keyPath\$($_.Name) = $val"
            }
    } catch {}
}

# --- 07 Insecure file permissions (sample high-value paths) ---
$checkPaths = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "C:\Program Files",
    "C:\Program Files (x86)"
)
foreach ($p in $checkPaths) {
    if ((Test-Path $p) -and (Test-PathWritable $p)) {
        Write-Finding -Category "Filesystem" -Severity "HIGH" -Title "Writable sensitive directory" `
            -Detail $p -Remediation "Fix ACLs. PoC: pocs/07-insecure-file-perms"
    }
}

# --- 08 Stored credentials ---
$cmdkey = cmdkey /list 2>&1 | Out-String
if ($cmdkey -match "Target:") {
    $count = ([regex]::Matches($cmdkey, "Target:")).Count
    Write-Finding -Category "Credentials" -Severity "MEDIUM" -Title "Stored credentials in Credential Manager" `
        -Detail "$count target(s) found. Run cmdkey /list for details." `
        -Remediation "Remove unused credentials; use Windows Hello/SSO. PoC: pocs/08-stored-credentials"
}

# --- 09 AutoLogon ---
$winlogon = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
if ($winlogon.AutoAdminLogon -eq 1 -and $winlogon.DefaultPassword) {
    Write-Finding -Category "Credentials" -Severity "HIGH" -Title "AutoLogon credentials in registry" `
        -Detail "User: $($winlogon.DefaultDomainName)\$($winlogon.DefaultUserName) — password present (redacted)" `
        -Remediation "Disable AutoAdminLogon; remove DefaultPassword. PoC: pocs/09-autologon-creds"
}

# --- 10 Token privileges ---
$privs = whoami /priv 2>&1 | Out-String
$dangerous = @{
    "SeImpersonatePrivilege"        = "HIGH"
    "SeAssignPrimaryTokenPrivilege" = "HIGH"
    "SeBackupPrivilege"             = "HIGH"
    "SeRestorePrivilege"            = "HIGH"
    "SeDebugPrivilege"              = "HIGH"
    "SeTakeOwnershipPrivilege"      = "MEDIUM"
    "SeLoadDriverPrivilege"         = "HIGH"
}
foreach ($priv in $dangerous.Keys) {
    if ($privs -match "$priv\s+.*Enabled") {
        Write-Finding -Category "Privileges" -Severity $dangerous[$priv] -Title "Dangerous privilege enabled: $priv" `
            -Detail "whoami /priv shows Enabled." `
            -Remediation "Remove unnecessary privilege assignments."
    }
}

# --- 11 UAC ---
if (-not $isAdmin) {
    $uacKey = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
    Write-Finding -Category "UAC" -Severity "INFO" -Title "UAC EnableLUA" `
        -Detail "EnableLUA=$($uacKey.EnableLUA) ConsentPromptBehaviorAdmin=$($uacKey.ConsentPromptBehaviorAdmin)"
    if ($groups -match "S-1-5-32-544") {
        $fod = Test-Path "HKCU:\Software\Classes\ms-settings\shell\open\command"
        if ($fod) {
            Write-Finding -Category "UAC" -Severity "MEDIUM" -Title "Potential fodhelper UAC bypass registry key exists" `
                -Detail "HKCU\Software\Classes\ms-settings\shell\open\command present" `
                -Remediation "Remove hijack keys. PoC: pocs/13-uac-bypass"
        }
    }
}

# --- 12 GPP passwords ---
if ($env:USERDNSDOMAIN) {
    $sysvol = "\\$($env:USERDNSDOMAIN)\SYSVOL\$($env:USERDNSDOMAIN)\Policies"
    if (Test-Path $sysvol) {
        $gpp = Get-ChildItem $sysvol -Recurse -Filter *.xml -ErrorAction SilentlyContinue |
            Select-String -Pattern "cpassword" -SimpleMatch -ErrorAction SilentlyContinue
        if ($gpp) {
            Write-Finding -Category "Domain" -Severity "HIGH" -Title "GPP cpassword found in SYSVOL" `
                -Detail "Files: $(($gpp | Select-Object -First 3).Path -join '; ')" `
                -Remediation "Remove GPP passwords; deploy LAPS. PoC: pocs/14-gpp-passwords"
        }
    }
}

# --- 13 Writable Program Files subdirs ---
@("C:\Program Files", "C:\Program Files (x86)") | ForEach-Object {
    if (Test-Path $_) {
        Get-ChildItem $_ -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            if (Test-PathWritable $_.FullName) {
                Write-Finding -Category "Filesystem" -Severity "HIGH" -Title "Writable Program Files subdirectory" `
                    -Detail $_.FullName -Remediation "Fix ACLs. PoC: pocs/15-writable-program-files"
            }
        }
    }
}

# --- 14 WDIGEST / Credential Guard ---
$wdigest = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -ErrorAction SilentlyContinue
if ($wdigest.UseLogonCredential -eq 1) {
    Write-Finding -Category "Credentials" -Severity "HIGH" -Title "WDigest UseLogonCredential enabled" `
        -Detail "Plaintext creds may be cached in LSASS." `
        -Remediation "Set UseLogonCredential=0 and deploy Credential Guard."
}

try {
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
    Write-Finding -Category "Credentials" -Severity "INFO" -Title "Credential Guard status" `
        -Detail "Available=$($dg.SecurityServicesConfigured) Running=$($dg.SecurityServicesRunning)"
} catch {}

# --- 14 LSASS PPL ---
$run = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
if ($run.RunAsPPL -ne 1) {
    Write-Finding -Category "Credentials" -Severity "MEDIUM" -Title "LSASS not running as PPL" `
        -Detail "RunAsPPL not set — LSASS protection reduced." `
        -Remediation "Enable RunAsPPL via registry/GPO."
}

# --- Summary ---
Write-Host ""
Write-Host "=== Summary ===" -ForegroundColor Cyan
$high   = @($Script:Findings | Where-Object Severity -eq "HIGH").Count
$medium = @($Script:Findings | Where-Object Severity -eq "MEDIUM").Count
$low    = @($Script:Findings | Where-Object Severity -eq "LOW").Count
Write-Host "HIGH: $high | MEDIUM: $medium | LOW: $low | Total: $($Script:Findings.Count)" -ForegroundColor White

if ($OutputFile) {
    $report = @()
    $report += "Windows Privilege Escalation Report"
    $report += "Generated: $(Get-Date)"
    $report += "Host: $env:COMPUTERNAME | User: $env:USERNAME"
    $report += "=" * 60
    foreach ($f in ($Script:Findings | Sort-Object { switch ($_.Severity) { "HIGH" {0} "MEDIUM" {1} "LOW" {2} default {3} } })) {
        $report += ""
        $report += "[$($f.Severity)] $($f.Title)"
        $report += "  Category: $($f.Category)"
        $report += "  Detail: $($f.Detail)"
        if ($f.Remediation) { $report += "  Remediation: $($f.Remediation)" }
    }
    $report | Out-File -FilePath $OutputFile -Encoding UTF8
    Write-Host "Report saved to: $OutputFile" -ForegroundColor Green
}

return $Script:Findings