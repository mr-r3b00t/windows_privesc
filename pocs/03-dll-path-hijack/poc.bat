@echo off
echo [03] PATH Hijack PoC
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0poc.ps1"
pause