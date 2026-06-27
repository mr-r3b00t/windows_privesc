@echo off
echo [14] GPP Password Detection
if defined USERDNSDOMAIN (
    dir /s /b "\\%USERDNSDOMAIN%\SYSVOL\%USERDNSDOMAIN%\Policies\*.xml" 2>nul | findstr /i Groups
) else (
    echo Not domain-joined
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause