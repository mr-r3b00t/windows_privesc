@echo off
echo [07] Insecure File Permissions
icacls "%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp" 2>nul
icacls "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause