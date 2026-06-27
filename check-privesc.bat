@echo off
REM Windows Privilege Escalation Checker (Batch) - Authorised penetration test use only
REM Runs standalone CMD checks and invokes PowerShell checker

setlocal EnableDelayedExpansion
title PrivEsc Checker - Authorised Pentest

echo.
echo ============================================================
echo   Windows 10/11 Privilege Escalation Checker (Batch)
echo   Authorised penetration test use only
echo ============================================================
echo   Host: %COMPUTERNAME%
echo   User: %USERNAME%
echo   Date: %DATE% %TIME%
echo ============================================================
echo.

set "REPORT=%TEMP%\privesc-batch-%RANDOM%.txt"
echo Windows PrivEsc Batch Report > "%REPORT%"
echo Generated: %DATE% %TIME% >> "%REPORT%"
echo Host: %COMPUTERNAME% User: %USERNAME% >> "%REPORT%"
echo. >> "%REPORT%"

call :section "=== CONTEXT ==="
whoami
whoami /groups
whoami /priv
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type" /C:"Hotfix"
echo.

call :section "=== UNQUOTED SERVICE PATHS ==="
wmic service get name,pathname,startname 2>nul | findstr /i /v "\"" | findstr /i " "
if errorlevel 1 echo [INFO] No unquoted paths with spaces found via WMIC filter
echo.

call :section "=== ALWAYS INSTALL ELEVATED ==="
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated 2>nul
reg query "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated 2>nul
echo.

call :section "=== AUTOLOGON CREDENTIALS ==="
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword 2>nul
if not errorlevel 1 echo [HIGH] DefaultPassword value exists in Winlogon key
echo.

call :section "=== REGISTRY AUTORUN ==="
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" 2>nul
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" 2>nul
echo.

call :section "=== STORED CREDENTIALS ==="
cmdkey /list
echo.

call :section "=== SCHEDULED TASKS (verbose sample) ==="
schtasks /query /fo LIST /v 2>nul | findstr /i "TaskName Run As User Author"
echo.

call :section "=== UAC SETTINGS ==="
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin 2>nul
reg query "HKCU\Software\Classes\ms-settings\shell\open\command" 2>nul
if not errorlevel 1 echo [MEDIUM] ms-settings hijack key may exist
echo.

call :section "=== WDIGEST ==="
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential 2>nul
echo.

call :section "=== LSASS PPL ==="
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL 2>nul
echo.

call :section "=== WRITABLE PATH CHECK ==="
for %%P in (%PATH:;= %) do (
    if exist "%%P" (
        echo.>"%%P\.__write_test_%RANDOM%" 2>nul
        if not errorlevel 1 (
            echo [HIGH] Writable PATH entry: %%P
            echo [HIGH] Writable PATH: %%P >> "%REPORT%"
            del "%%P\.__write_test_%RANDOM%" 2>nul
        )
    )
)
echo.

call :section "=== POWERSHELL DEEP CHECK ==="
set "PSSCRIPT=%~dp0check-privesc.ps1"
if exist "%PSSCRIPT%" (
    echo Running: powershell -ExecutionPolicy Bypass -File "%PSSCRIPT%"
    powershell -NoProfile -ExecutionPolicy Bypass -File "%PSSCRIPT%" -OutputFile "%TEMP%\privesc-ps-report.txt"
    if exist "%TEMP%\privesc-ps-report.txt" (
        echo PowerShell report: %TEMP%\privesc-ps-report.txt
        type "%TEMP%\privesc-ps-report.txt"
    )
) else (
    echo [WARN] check-privesc.ps1 not found beside this batch file
)
echo.

echo ============================================================
echo   Batch report saved: %REPORT%
echo ============================================================
pause
exit /b 0

:section
echo %~1
echo %~1 >> "%REPORT%"
exit /b 0