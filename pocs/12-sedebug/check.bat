@echo off
echo [12] SeDebugPrivilege Detection
whoami /priv | findstr /i SeDebug
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause