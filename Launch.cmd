@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Setup required. Follow README.md to install Python and dependencies.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" src\gui.py
if errorlevel 1 pause
