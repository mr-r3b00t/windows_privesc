@echo off
echo [02] Weak Service Permissions Detection
echo Run accesschk if available:
where accesschk >nul 2>&1 && (
    accesschk -uwcqv %USERNAME% * /accepteula 2>nul
) || echo accesschk not in PATH — use check.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause