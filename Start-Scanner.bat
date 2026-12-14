@echo off
rem Code Security Scanner - double-click this file to set up (first time) and start the tool.
setlocal EnableExtensions DisableDelayedExpansion
title Code Security Scanner
cd /d "%~dp0"

if not exist "%~dp0scripts\setup.ps1" goto not_extracted

echo.
echo  ==============================================================
echo    Code Security Scanner
echo    Checking the setup. The first run downloads about 250 MB
echo    and takes a few minutes. Later starts take a few seconds.
echo  ==============================================================

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup.ps1"
if errorlevel 1 goto setup_failed

set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
echo.
echo  Starting the dashboard. Your web browser opens automatically.
echo  Keep this window open while you use the tool.
echo  To stop the tool, close this window or press Ctrl+C.
echo.
"%~dp0.venv\Scripts\python.exe" -m scanner serve
if errorlevel 1 goto run_failed
exit /b 0

:not_extracted
echo.
echo  The tool files were not found next to this file.
echo  Extract the whole ZIP file first, for example to C:\CodeScanner,
echo  then double-click Start-Scanner.bat inside the extracted folder.
echo.
pause
exit /b 1

:setup_failed
echo.
echo  Setup did not finish. Read the red ERROR message above,
echo  fix the problem, then double-click Start-Scanner.bat again.
echo.
pause
exit /b 1

:run_failed
echo.
echo  The dashboard stopped with an error. See the messages above.
echo.
pause
exit /b 1
