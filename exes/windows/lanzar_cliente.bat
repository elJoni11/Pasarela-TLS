@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0..\.."

set "PKI_DIR=%USERPROFILE%\pki"
if not "%~1"=="" set "PKI_DIR=%~1"

if exist ".venv\Scripts\activate.bat" (
    call .venv\Scripts\activate.bat
)

set /p RESP="Quieres actualizar la IP de la pasarela en config\robots.json antes de arrancar? (s/N): "
if /i "%RESP%"=="s" (
    set /p IP_PAS="Nueva IP de la Pasarela (ej. 10.172.21.30): "
    if not exist "config" mkdir config
    python -c "import json, os; p=r'%PKI_DIR%'; cfg=[{'id':0,'ip':'%IP_PAS%','puerto':3000,'tipo':'primaria','ca_cert':os.path.join(p,'publico','ca.crt'),'cert':os.path.join(p,'cliente-a','cliente-a.crt'),'key':os.path.join(p,'cliente-a','cliente-a.key'),'base_pos':[0.0,0.0,0.0,0.0,0.0,0.0]}]; open('config/robots.json','w',encoding='utf-8').write(json.dumps(cfg,indent=4)); print('[OK] config/robots.json actualizado.')"
)

python src\cliente.py
pause