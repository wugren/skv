@echo off
rem Give PowerShell the original stdin. Keep NUL for cmd's Ctrl+C prompt.
call :run %* 3<&0 <nul
exit /b %errorlevel%

:run
powershell.exe -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0run-debug.ps1" %* <&3
