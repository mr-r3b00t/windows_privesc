@echo off
echo [08] Stored Credentials
cmdkey /list
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause