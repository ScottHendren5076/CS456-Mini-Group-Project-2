@echo off
REM One-command setup + run for Windows (cmd.exe):   setup.bat     (add "test" to run the tests instead)
REM Creates a venv, installs requirements, creates + seeds the SQLite DB, starts http://localhost:8000
setlocal
cd /d "%~dp0"

set PYCMD=
where py >nul 2>nul && set PYCMD=py
if "%PYCMD%"=="" where python >nul 2>nul && set PYCMD=python
if "%PYCMD%"=="" (
  echo Python 3.9+ is required: https://www.python.org/downloads/
  exit /b 1
)

echo ==^> Creating virtual environment (venv\)
if not exist venv (%PYCMD% -m venv venv || exit /b 1)
echo ==^> Installing dependencies
venv\Scripts\python.exe -m pip install --quiet --upgrade pip
venv\Scripts\python.exe -m pip install --quiet -r requirements.txt || exit /b 1
echo ==^> Creating and seeding database (data\inventory.db)
venv\Scripts\python.exe -m app.seed --reset || exit /b 1
if /I "%1"=="test" (
  venv\Scripts\python.exe -m pytest -q
  exit /b %errorlevel%
)
echo ==^> Starting server at http://localhost:8000
venv\Scripts\python.exe run.py
