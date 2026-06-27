# Windows 10/11 Privilege Escalation Toolkit

**Authorised penetration testing only.** Use within signed scope and ROE.

## Contents

| Path | Description |
|------|-------------|
| `index.html` | Full HTML guide with methodology, scenarios, and examples |
| `scripts/check-privesc.ps1` | Primary automated enumeration (20+ checks) |
| `scripts/check-privesc.bat` | Batch launcher + CMD-native checks |
| `pocs/<scenario>/` | Per-scenario `check.ps1`, `check.bat`, `poc.ps1`, `poc.bat` |
| `pocs/run-all-checks.ps1` | Run every scenario detector |

## Quick Start (on target Windows host)

```bat
REM Copy entire folder to target, then:
scripts\check-privesc.bat

REM Or PowerShell only:
powershell -ExecutionPolicy Bypass -File scripts\check-privesc.ps1 -OutputFile C:\Temp\report.txt

REM All scenario checks:
pocs\run-all-checks.bat
```

## PoC Safety

PoCs write markers to `C:\ProgramData\PrivEscPOC\proof.txt` — they do **not** ship exploit payloads, modify production services without explicit approval, or exfiltrate credentials in logs.

## Scenarios Covered

1. Unquoted service paths
2. Weak service permissions
3. DLL / PATH hijacking
4. AlwaysInstallElevated
5. Writable scheduled tasks
6. Registry autorun
7. Insecure file permissions
8. Stored credentials
9. AutoLogon registry credentials
10. SeImpersonatePrivilege
11. SeBackupPrivilege
12. SeDebugPrivilege
13. UAC bypass vectors
14. GPP passwords (SYSVOL)
15. Writable Program Files

Open `index.html` in a browser for the full guide.