@echo off
REM [01] Unquoted service path PoC — simulation only
echo [01] Unquoted Service Path PoC
if not exist "C:\ProgramData\PrivEscPOC" mkdir "C:\ProgramData\PrivEscPOC" 2>nul
echo PrivEsc PoC - 01-unquoted-service-path > "C:\ProgramData\PrivEscPOC\proof.txt"
echo User: %USERNAME% >> "C:\ProgramData\PrivEscPOC\proof.txt"
echo Time: %DATE% %TIME% >> "C:\ProgramData\PrivEscPOC\proof.txt"
echo Simulated binary: %TEMP%\Corp.exe.simulated >> "C:\ProgramData\PrivEscPOC\proof.txt"
echo Simulated planted binary > "%TEMP%\Corp.exe.simulated"
echo [VULN] Marker: C:\ProgramData\PrivEscPOC\proof.txt
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0poc.ps1"
pause