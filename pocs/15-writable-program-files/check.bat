@echo off
echo [15] Writable Program Files Detection
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause