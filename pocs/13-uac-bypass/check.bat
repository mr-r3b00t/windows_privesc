@echo off
echo [13] UAC Bypass Detection
whoami /groups | findstr /i "S-1-5-32-544"
reg query "HKCU\Software\Classes\ms-settings\shell\open\command" 2>nul
reg query "HKCU\Software\Classes\mscfile\shell\open\command" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause