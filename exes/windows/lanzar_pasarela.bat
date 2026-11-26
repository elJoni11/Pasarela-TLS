@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0..\.."

if exist ".venv\Scripts\activate.bat" (
    call .venv\Scripts\activate.bat
)

if not exist "config\config.json" (
    echo [ERROR] No existe config\config.json. Ejecuta primero exes\windows\refirmar.bat
    pause
    exit /b 1
)

echo [INFO] Lanzando Pasarela TLS 1.3...
python src\pasarela.py --config config\config.json
pause