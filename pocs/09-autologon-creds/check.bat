@echo off
echo [09] AutoLogon Credentials
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause