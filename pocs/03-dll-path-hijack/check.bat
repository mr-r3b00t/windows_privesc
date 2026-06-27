@echo off
echo [03] DLL / PATH Hijack Detection
echo Writable PATH entries:
for %%P in (%PATH:;= %) do (
    if exist "%%P" (
        echo.>"%%P\.__hijack_test" 2>nul && (
            echo [VULN] %%P
            del "%%P\.__hijack_test" 2>nul
        )
    )
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check.ps1"
pause