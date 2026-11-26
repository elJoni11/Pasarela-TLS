@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul

echo ==================================================
echo     GENERADOR DE PKI Y CERTIFICADOS TLS 1.3
echo ==================================================

:: Detectar OpenSSL (PATH o Git for Windows)
set "OPENSSL_BIN=openssl"
where openssl >nul 2>&1
if errorlevel 1 (
    if exist "C:\Program Files\Git\usr\bin\openssl.exe" (
        set "OPENSSL_BIN=C:\Program Files\Git\usr\bin\openssl.exe"
    ) else (
        echo [ERROR] No se encontro OpenSSL. Instalalo con:
        echo         winget install -e --id FireDaemon.OpenSSL
        pause
        exit /b 1
    )
)

:: 1. Consulta interactiva de variables
set /p NUM_ESTUDIANTE="Introduce tu numero de estudiante (N): "
set /p IP_PASARELA="Introduce la IP de la Pasarela (ej. 10.172.18.18): "

echo.
echo Introduce las contrasenas para proteger las claves privadas (no se mostraran):
call :leer_password "Contrasena para la CA raiz" PASS_CA
call :leer_password "Contrasena para la Pasarela" PASS_PASARELA
call :leer_password "Contrasena para Cliente A" PASS_CLIENTE_A
call :leer_password "Contrasena para Cliente B" PASS_CLIENTE_B

echo.
set "BASE_DIR=%USERPROFILE%\pki"
echo [INFO] Creando estructura de directorios en %BASE_DIR%...
mkdir "%BASE_DIR%\ca-privado" "%BASE_DIR%\publico" "%BASE_DIR%\pasarela" "%BASE_DIR%\cliente-a" "%BASE_DIR%\cliente-b" 2>nul

pushd "%BASE_DIR%"
icacls "%BASE_DIR%\ca-privado" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" >nul

:: 2. Creacion de ficheros de extensiones
echo [INFO] Generando ficheros de extensiones (pasarela.ext y cliente.ext)...
(
echo basicConstraints = critical, CA:FALSE
echo keyUsage = critical, digitalSignature
echo extendedKeyUsage = serverAuth
echo subjectAltName = IP:%IP_PASARELA%
echo subjectKeyIdentifier = hash
echo authorityKeyIdentifier = keyid, issuer
) > pasarela.ext

(
echo basicConstraints = critical, CA:FALSE
echo keyUsage = critical, digitalSignature
echo extendedKeyUsage = clientAuth
echo subjectKeyIdentifier = hash
echo authorityKeyIdentifier = keyid, issuer
) > cliente.ext

:: 3. Crear CA raiz autofirmada
echo [INFO] Generando CA raiz autofirmada...
"%OPENSSL_BIN%" req -x509 -newkey rsa:2048 -sha256 -days 730 ^
  -keyout ca-privado\ca.key -out publico\ca.crt ^
  -passout env:PASS_CA ^
  -subj "/CN=CA Robot Lab - estudiante %NUM_ESTUDIANTE%" ^
  -addext "basicConstraints=critical,CA:TRUE" ^
  -addext "keyUsage=critical,keyCertSign,cRLSign"
if errorlevel 1 goto :ERROR

:: 4. Generar claves y peticiones CSR de los equipos
echo [INFO] Generando claves y CSRs para Pasarela, Cliente A y Cliente B...
"%OPENSSL_BIN%" req -new -newkey rsa:2048 ^
  -keyout pasarela\pasarela.key -out pasarela\pasarela.csr ^
  -passout env:PASS_PASARELA ^
  -subj "/CN=pasarela-ur3e"
if errorlevel 1 goto :ERROR

"%OPENSSL_BIN%" req -new -newkey rsa:2048 ^
  -keyout cliente-a\cliente-a.key -out cliente-a\cliente-a.csr ^
  -passout env:PASS_CLIENTE_A ^
  -subj "/CN=cliente-a"
if errorlevel 1 goto :ERROR

"%OPENSSL_BIN%" req -new -newkey rsa:2048 ^
  -keyout cliente-b\cliente-b.key -out cliente-b\cliente-b.csr ^
  -passout env:PASS_CLIENTE_B ^
  -subj "/CN=cliente-b"
if errorlevel 1 goto :ERROR

:: 5. Firma de certificados por la CA
echo [INFO] Firmando certificados con la CA...
"%OPENSSL_BIN%" x509 -req -in pasarela\pasarela.csr ^
  -CA publico\ca.crt -CAkey ca-privado\ca.key -CAserial ca-privado\ca.srl -CAcreateserial ^
  -passin env:PASS_CA -days 365 -sha256 -extfile pasarela.ext ^
  -out pasarela\pasarela.crt
if errorlevel 1 goto :ERROR

"%OPENSSL_BIN%" x509 -req -in cliente-a\cliente-a.csr ^
  -CA publico\ca.crt -CAkey ca-privado\ca.key -CAserial ca-privado\ca.srl ^
  -passin env:PASS_CA -days 365 -sha256 -extfile cliente.ext ^
  -out cliente-a\cliente-a.crt
if errorlevel 1 goto :ERROR

"%OPENSSL_BIN%" x509 -req -in cliente-b\cliente-b.csr ^
  -CA publico\ca.crt -CAkey ca-privado\ca.key -CAserial ca-privado\ca.srl ^
  -passin env:PASS_CA -days 365 -sha256 -extfile cliente.ext ^
  -out cliente-b\cliente-b.crt
if errorlevel 1 goto :ERROR

:: 6. Proteger claves privadas (equivalente a chmod 600 en Windows)
echo [INFO] Restringiendo permisos de las claves privadas solo al propietario...
for %%F in (ca-privado\ca.key pasarela\pasarela.key cliente-a\cliente-a.key cliente-b\cliente-b.key) do (
    icacls "%BASE_DIR%\%%F" /inheritance:r /grant:r "%USERNAME%:F" >nul
)

:: 7. Verificacion de la cadena
echo [INFO] Verificando certificados emitidos contra la CA...
"%OPENSSL_BIN%" verify -CAfile publico\ca.crt pasarela\pasarela.crt cliente-a\cliente-a.crt cliente-b\cliente-b.crt
if errorlevel 1 goto :ERROR

:: 8. Empaquetado automatico para la Maquina Virtual / Cliente
echo [INFO] Creando paquete tar.gz exclusivo para la maquina cliente...
tar -czf "%USERPROFILE%\paquete_cliente.tar.gz" -C "%BASE_DIR%" ^
  publico/ca.crt ^
  cliente-a/cliente-a.crt cliente-a/cliente-a.key ^
  cliente-b/cliente-b.crt cliente-b/cliente-b.key
if errorlevel 1 goto :ERROR

icacls "%USERPROFILE%\paquete_cliente.tar.gz" /inheritance:r /grant:r "%USERNAME%:F" >nul

popd
goto :LIMPIAR_OK

:ERROR
popd
echo.
echo [ERROR] Ha ocurrido un fallo durante la generacion de la PKI.
call :limpiar_vars
pause
exit /b 1

:LIMPIAR_OK
call :limpiar_vars
echo.
echo ==========================================================================
echo  [OK] PKI creada y verificada con exito!
echo  Archivo generado: %USERPROFILE%\paquete_cliente.tar.gz
echo  Contiene unicamente publico/ca.crt, cliente-a/* y cliente-b/*.
echo  En la maquina cliente descomprimelo en %%USERPROFILE%%\pki (o ~/pki) con:
echo    mkdir pki ^&^& tar -xzf paquete_cliente.tar.gz -C pki
echo ==========================================================================
pause
exit /b 0

:limpiar_vars
set "PASS_CA="
set "PASS_PASARELA="
set "PASS_CLIENTE_A="
set "PASS_CLIENTE_B="
exit /b 0

:leer_password
set "PROMPT_TXT=%~1"
set "TARGET_VAR=%~2"
:lp_loop
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "$p = Read-Host -AsSecureString '%PROMPT_TXT%'; [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p))"`) do set "P1=%%P"
if not defined P1 (
    echo [ERROR] La contrasena no puede estar vacia.
    goto :lp_loop
)
if "!P1:~3,1!"=="" (
    echo [ERROR] OpenSSL exige al menos 4 caracteres. Intentalo de nuevo.
    goto :lp_loop
)
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "$p = Read-Host -AsSecureString 'Repite la contrasena'; [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p))"`) do set "P2=%%P"
if not "!P1!"=="!P2!" (
    echo [ERROR] Las contrasenas no coinciden. Intentalo de nuevo.
    goto :lp_loop
)
set "%TARGET_VAR%=!P1!"
set "P1="
set "P2="
exit /b 0