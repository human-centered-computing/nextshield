@echo off
call "%~dp0..\NextSetup\LOCALHOST\win-run-module.cmd" "%~dp0mac-run" "%~1"
exit /b %ERRORLEVEL%
