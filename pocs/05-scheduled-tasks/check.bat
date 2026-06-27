@echo off
echo [05] Scheduled Tasks Detection
schtasks /query /fo LIST /v | findstr /i "TaskName Run As User Task To Run"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause