@echo off
setlocal
set "ELECTRON_RUN_AS_NODE=1"
"%~dp0PerfInject Desktop.exe" "%~dp0resources\app.asar\build\index.js"
exit /b %errorlevel%
