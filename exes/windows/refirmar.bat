@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
cd /d "%~dp0..\.."

set "PKI_DIR=%USERPROFILE%\pki"
if not "%~1"=="" set "PKI_DIR=%~1"

set "OPENSSL_BIN=openssl"
where openssl >nul 2>&1
if errorlevel 1 (
    if exist "C:\Program Files\Git\usr\bin\openssl.exe" (
        set "OPENSSL_BIN=C:\Program Files\Git\usr\bin\openssl.exe"
    ) else (
        echo [ERROR] No se encontro OpenSSL.
        pause
        exit /b 1
    )
)

echo ==================================================
echo    REFIRMA DE CERTIFICADO PASARELA (NUEVA IP)
echo ==================================================
if not exist "%PKI_DIR%\ca-privado\ca.key" (
    echo [ERROR] No existe %PKI_DIR%\ca-privado\ca.key
    pause
    exit /b 1
)
if not exist "%PKI_DIR%\pasarela\pasarela.csr" (
    echo [ERROR] No existe %PKI_DIR%\pasarela\pasarela.csr
    pause
    exit /b 1
)

ipconfig | findstr /i "IPv4"
echo.
set /p IP_PASARELA="Introduce la NUEVA IP de la Pasarela (SAN): "
set /p IP_ROBOT="Introduce la IP del Robot UR3e destino (ej. 10.172.21.203): "
set /p PUERTO_ROBOT="Introduce el puerto del Robot [30001]: "
if "%PUERTO_ROBOT%"=="" set "PUERTO_ROBOT=30001"

(
echo basicConstraints = critical, CA:FALSE
echo keyUsage = critical, digitalSignature
echo extendedKeyUsage = serverAuth
echo subjectAltName = IP:%IP_PASARELA%
echo subjectKeyIdentifier = hash
echo authorityKeyIdentifier = keyid, issuer
) > "%PKI_DIR%\pasarela.ext"

echo [INFO] Refirmando pasarela.crt (introduce la contrasena de ca.key)...
"%OPENSSL_BIN%" x509 -req ^
  -in "%PKI_DIR%\pasarela\pasarela.csr" ^
  -CA "%PKI_DIR%\publico\ca.crt" ^
  -CAkey "%PKI_DIR%\ca-privado\ca.key" ^
  -CAserial "%PKI_DIR%\ca-privado\ca.srl" -CAcreateserial ^
  -days 365 -sha256 ^
  -extfile "%PKI_DIR%\pasarela.ext" ^
  -out "%PKI_DIR%\pasarela\pasarela.crt"
if errorlevel 1 (
    echo [ERROR] Fallo al refirmar el certificado.
    pause
    exit /b 1
)

"%OPENSSL_BIN%" verify -CAfile "%PKI_DIR%\publico\ca.crt" "%PKI_DIR%\pasarela\pasarela.crt"
"%OPENSSL_BIN%" x509 -in "%PKI_DIR%\pasarela\pasarela.crt" -noout -ext subjectAltName

if not exist "config" mkdir config
python -c "import json, os; p=r'%PKI_DIR%'; cfg={'pasarela':{'ip':'%IP_PASARELA%','puerto':3000,'ca_cert':os.path.join(p,'publico','ca.crt'),'cert':os.path.join(p,'pasarela','pasarela.crt'),'key':os.path.join(p,'pasarela','pasarela.key'),'handshake_timeout':10},'destino':{'ip':'%IP_ROBOT%','puerto':int('%PUERTO_ROBOT%')},'autorizacion':{'clientes_permitidos':['cliente-a']},'log':{'fichero':'pasarela.log'}}; open('config/config.json','w',encoding='utf-8').write(json.dumps(cfg,indent=2)); print('[OK] config/config.json actualizado.')"

pause