@echo off
echo [06] Registry Autorun Detection
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause