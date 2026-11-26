@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
cd /d "%~dp0..\.."

echo ==================================================
echo    SETUP DE ENTORNO WINDOWS - UR3e TLS 1.3
echo ==================================================
echo   [1] Configurar este PC como PASARELA
echo   [2] Configurar este PC como CLIENTE
echo   [3] Configurar AMBOS (Pasarela + Cliente)
set /p MODO="Selecciona una opcion (1-3): "

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3 no encontrado. Instalalo con:
    echo         winget install -e --id Python.Python.3.12
    pause
    exit /b 1
)
python --version

where openssl >nul 2>&1
if errorlevel 1 (
    if exist "C:\Program Files\Git\usr\bin\openssl.exe" (
        echo [INFO] OpenSSL encontrado en Git for Windows.
    ) else (
        echo [AVISO] OpenSSL no encontrado. Instalalo con:
        echo         winget install -e --id FireDaemon.OpenSSL
    )
) else (
    openssl version
)

if not exist ".venv" (
    echo [INFO] Creando entorno virtual .venv...
    python -m venv .venv
)

call .venv\Scripts\activate.bat
python -m pip install --upgrade pip

if "%MODO%"=="2" goto :INSTALAR_CLI
if "%MODO%"=="3" goto :INSTALAR_CLI
goto :FIN_DEPS

:INSTALAR_CLI
echo [INFO] Instalando dependencias del cliente (pybullet, numpy)...
pip install pybullet numpy
if exist "requirements.txt" pip install -r requirements.txt

:FIN_DEPS
if "%MODO%"=="1" goto :AVISO_FW
if "%MODO%"=="3" goto :AVISO_FW
goto :FIN

:AVISO_FW
echo.
echo [INFO] Para abrir el puerto TCP 3000 en Windows Firewall (como Administrador):
echo        netsh advfirewall firewall add rule name="Pasarela TLS UR3e" dir=in action=allow protocol=TCP localport=3000

:FIN
echo.
echo [OK] Entorno preparado. Direcciones IP de este equipo:
ipconfig | findstr /i "IPv4"
pause