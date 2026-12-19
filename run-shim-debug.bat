@echo off
rem Redirect the input of the subroutine so Ctrl+C does not wait for a Y/N reply.
call :run %* <nul
exit /b %errorlevel%

:run
powershell.exe -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0run-shim-debug.ps1" %*
