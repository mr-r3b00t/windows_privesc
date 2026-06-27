@echo off
echo [10] SeImpersonatePrivilege Detection
whoami /priv | findstr /i "SeImpersonate SeAssignPrimary"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause