@echo off
echo [04] AlwaysInstallElevated Detection
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause