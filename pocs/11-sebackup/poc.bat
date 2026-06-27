@echo off
echo [11] SeBackupPrivilege PoC
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0poc.ps1"
pause