#!/usr/bin/env bash
# ==============================================================================
# pki_generator.sh - Generador automatizado de la PKI para la práctica del UR3e
# ==============================================================================
set -euo pipefail

echo "=================================================="
echo "    GENERADOR DE PKI Y CERTIFICADOS TLS 1.3       "
echo "=================================================="

leer_password() {
  local prompt="$1"
  local var_name="$2"
  local pass1 pass2
  while true; do
    read -r -s -p "$prompt" pass1; echo ""
    if [[ ${#pass1} -lt 4 ]]; then
      echo "[ERROR] OpenSSL exige al menos 4 caracteres. Inténtalo de nuevo."
      continue
    fi
    read -r -s -p "Repite la contraseña: " pass2; echo ""
    if [[ "$pass1" != "$pass2" ]]; then
      echo "[ERROR] Las contraseñas no coinciden. Inténtalo de nuevo."
    else
      printf -v "$var_name" '%s' "$pass1"
      break
    fi
  done
}

# 1. Consulta interactiva de variables
read -r -p "Introduce tu número de estudiante (N): " NUM_ESTUDIANTE
read -r -p "Introduce la IP de la Pasarela (ej. 10.172.18.18): " IP_PASARELA

echo ""
echo "Introduce las contraseñas para proteger las claves privadas (no se mostrarán):"
leer_password "Contraseña para la CA raíz: " PASS_CA
leer_password "Contraseña para la Pasarela: " PASS_PASARELA
leer_password "Contraseña para Cliente A: " PASS_CLIENTE_A
leer_password "Contraseña para Cliente B: " PASS_CLIENTE_B

export PASS_CA PASS_PASARELA PASS_CLIENTE_A PASS_CLIENTE_B
trap 'unset PASS_CA PASS_PASARELA PASS_CLIENTE_A PASS_CLIENTE_B' EXIT

echo ""
echo "[INFO] Creando estructura de directorios en ~/pki..."
BASE_DIR="$HOME/pki"
mkdir -p "$BASE_DIR/ca-privado" "$BASE_DIR/publico" "$BASE_DIR/pasarela" "$BASE_DIR/cliente-a" "$BASE_DIR/cliente-b"
cd "$BASE_DIR"
chmod 700 ca-privado

# 2. Creación de ficheros de extensiones
echo "[INFO] Generando ficheros de extensiones (pasarela.ext y cliente.ext)..."
cat <<EOF > pasarela.ext
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:$IP_PASARELA
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
EOF

cat <<EOF > cliente.ext
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
EOF

# 3. Crear CA raíz autofirmada
echo "[INFO] Generando CA raíz autofirmada..."
openssl req -x509 -newkey rsa:2048 -sha256 -days 730 \
  -keyout ca-privado/ca.key -out publico/ca.crt \
  -passout env:PASS_CA \
  -subj "/CN=CA Robot Lab - estudiante $NUM_ESTUDIANTE" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 4. Generar claves y peticiones CSR de los equipos
echo "[INFO] Generando claves y CSRs para Pasarela, Cliente A y Cliente B..."
openssl req -new -newkey rsa:2048 \
  -keyout pasarela/pasarela.key -out pasarela/pasarela.csr \
  -passout env:PASS_PASARELA \
  -subj "/CN=pasarela-ur3e"

openssl req -new -newkey rsa:2048 \
  -keyout cliente-a/cliente-a.key -out cliente-a/cliente-a.csr \
  -passout env:PASS_CLIENTE_A \
  -subj "/CN=cliente-a"

openssl req -new -newkey rsa:2048 \
  -keyout cliente-b/cliente-b.key -out cliente-b/cliente-b.csr \
  -passout env:PASS_CLIENTE_B \
  -subj "/CN=cliente-b"

# 5. Firma de certificados por la CA
echo "[INFO] Firmando certificados con la CA..."
openssl x509 -req -in pasarela/pasarela.csr \
  -CA publico/ca.crt -CAkey ca-privado/ca.key -CAserial ca-privado/ca.srl -CAcreateserial \
  -passin env:PASS_CA -days 365 -sha256 -extfile pasarela.ext \
  -out pasarela/pasarela.crt

openssl x509 -req -in cliente-a/cliente-a.csr \
  -CA publico/ca.crt -CAkey ca-privado/ca.key -CAserial ca-privado/ca.srl \
  -passin env:PASS_CA -days 365 -sha256 -extfile cliente.ext \
  -out cliente-a/cliente-a.crt

openssl x509 -req -in cliente-b/cliente-b.csr \
  -CA publico/ca.crt -CAkey ca-privado/ca.key -CAserial ca-privado/ca.srl \
  -passin env:PASS_CA -days 365 -sha256 -extfile cliente.ext \
  -out cliente-b/cliente-b.crt

# 6. Proteger claves privadas
echo "[INFO] Asignando permisos 600 a todas las claves privadas..."
chmod 600 ca-privado/ca.key pasarela/pasarela.key cliente-a/cliente-a.key cliente-b/cliente-b.key

# 7. Verificación de la cadena
echo "[INFO] Verificando certificados emitidos contra la CA..."
openssl verify -CAfile publico/ca.crt pasarela/pasarela.crt cliente-a/cliente-a.crt cliente-b/cliente-b.crt

# 8. Empaquetado automático para la Máquina Virtual / Cliente (conservando estructura)
echo "[INFO] Creando paquete tar.gz exclusivo para la máquina cliente..."
tar -czf "$HOME/paquete_cliente.tar.gz" -C "$BASE_DIR" \
  publico/ca.crt \
  cliente-a/cliente-a.crt cliente-a/cliente-a.key \
  cliente-b/cliente-b.crt cliente-b/cliente-b.key

chmod 600 "$HOME/paquete_cliente.tar.gz"

echo ""
echo "=========================================================================="
echo " [OK] ¡PKI creada y verificada con éxito!"
echo " Archivo generado: $HOME/paquete_cliente.tar.gz (permisos 600)"
echo " Contiene únicamente publico/ca.crt, cliente-a/* y cliente-b/*."
echo " En la máquina cliente descomprímelo en ~/pki con:"
echo "   mkdir -p ~/pki && tar -xzf paquete_cliente.tar.gz -C ~/pki"
echo "=========================================================================="