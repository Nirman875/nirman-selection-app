@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
)
call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
pip install -r requirements.txt
if "%NIRMAN_ADMIN_EMAIL%"=="" set /p NIRMAN_ADMIN_EMAIL=Initial admin email: 
if "%NIRMAN_ADMIN_PASSWORD%"=="" set /p NIRMAN_ADMIN_PASSWORD=Initial admin password (12+ chars): 
if "%NIRMAN_ADMIN_NAME%"=="" set NIRMAN_ADMIN_NAME=NIRMAN Administrator
if "%NIRMAN_SECRET_KEY%"=="" (
  echo Set NIRMAN_SECRET_KEY to a long random secret before real team use.
  echo For this first test only, the app creates a local development secret file.
)
python serve.py
pause
