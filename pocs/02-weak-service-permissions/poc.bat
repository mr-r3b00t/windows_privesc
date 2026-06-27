@echo off
echo [02] Weak Service Permissions PoC
if not exist "C:\ProgramData\PrivEscPOC" mkdir "C:\ProgramData\PrivEscPOC"
echo PoC 02 - weak service perms > "C:\ProgramData\PrivEscPOC\proof.txt"
echo User: %USERNAME% >> "C:\ProgramData\PrivEscPOC\proof.txt"
echo NOTE: Service not modified in batch PoC >> "C:\ProgramData\PrivEscPOC\proof.txt"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0poc.ps1"
pause