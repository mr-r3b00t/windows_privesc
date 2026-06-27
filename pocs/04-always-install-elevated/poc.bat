@echo off
echo [04] AlwaysInstallElevated PoC
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0poc.ps1"
pause