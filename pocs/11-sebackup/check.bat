@echo off
echo [11] SeBackupPrivilege Detection
whoami /priv | findstr /i SeBackup
whoami /groups | findstr /i "Backup Operators"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause