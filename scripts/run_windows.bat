@echo off
chcp 65001 >nul
cd /d "%~dp0\.."

if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv
    .venv\Scripts\pip.exe install setuptools
    .venv\Scripts\pip.exe install -r requirements.txt
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m secdeck.desktop %*
) else (
    .venv\Scripts\python.exe -m secdeck.desktop %*
)
