@echo off
REM [01] Unquoted service path detection
echo.
echo [01] Unquoted Service Path Detection
echo =====================================
wmic service get name,pathname,startname 2>nul | findstr /i /v "\"" | findstr /i " "
echo.
echo For writable path validation run check.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause