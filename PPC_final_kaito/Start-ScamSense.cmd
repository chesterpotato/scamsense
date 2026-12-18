@echo off
setlocal
cd /d "%~dp0"
if not exist "node_modules\playwright\package.json" (
  set "NODE_PATH=%TEMP%\scamsense-browser\node_modules"
  set "PLAYWRIGHT_BROWSERS_PATH=%TEMP%\scamsense-browser\browsers"
)
node demo\launch.cjs
if errorlevel 1 pause
