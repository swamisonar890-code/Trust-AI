@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (
  py -3 app.py --open --auto-port
) else (
  python app.py --open --auto-port
)
if errorlevel 1 echo If Python is missing, install Python 3.10 or newer from python.org and retry.
pause
