@echo off
echo [08] Stored Credentials PoC - enumeration only
cmdkey /list
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0poc.ps1"
pause