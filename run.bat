@echo off
setlocal
cd /d "%~dp0"
echo Starting JS Analyzer...

where python >nul 2>nul
if %errorlevel%==0 (
  python app.py
  goto done
)

where py >nul 2>nul
if %errorlevel%==0 (
  py -3 app.py
  goto done
)

echo.
echo Python 3.10+ was not found on PATH.
echo Install it from https://www.python.org/downloads/ and try again.
pause

:done
if errorlevel 1 pause
