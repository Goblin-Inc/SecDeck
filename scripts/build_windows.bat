@echo off
chcp 65001 >nul
cd /d "%~dp0\.."

echo [SecDeck] Сборка автономного Windows приложения SecDeck.exe ...
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv
    .venv\Scripts\pip.exe install setuptools
    .venv\Scripts\pip.exe install -r requirements.txt
)
.venv\Scripts\pip.exe install pyinstaller

.venv\Scripts\pyinstaller.exe --noconfirm --onedir --windowed --name "SecDeck" ^
    --add-data "web;web" ^
    --add-data "plugins;plugins" ^
    secdeck\desktop.py

echo.
echo [SecDeck] Готово! Приложение собрано в dist\SecDeck\SecDeck.exe
pause
