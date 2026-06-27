@echo off
echo Running all privesc checks...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-all-checks.ps1"
pause