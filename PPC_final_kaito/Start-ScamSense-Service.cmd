@echo off
setlocal
cd /d "%~dp0"
python -m backend.service
if errorlevel 1 pause
