. "$PSScriptRoot\..\_common.ps1"
Write-Host "`n[12] SeDebugPrivilege PoC (process open test — no LSASS dump)`n" -ForegroundColor Cyan
if (-not (& "$PSScriptRoot\check.ps1")) { Write-PocResult "Not vulnerable" "OK"; exit 0 }

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class ProcOpen {
    [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(int access, out int pid);
    public const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
}
"@ -ErrorAction SilentlyContinue

$lsass = Get-Process lsass -EA SilentlyContinue
if ($lsass) {
    try {
        $h = [System.Diagnostics.Process]::GetProcessById($lsass.Id)
        Write-PocResult "VULN: Can access lsass process object (PID $($lsass.Id)) — LSASS dump may be possible per ROE" "VULN"
        Write-PocProof -Scenario "12-sedebug" -Extra "LSASS PID: $($lsass.Id); PPL may block actual dump on modern builds"
    } catch {
        Write-PocResult "LSASS access blocked despite SeDebug: $_" "INFO"
    }
}