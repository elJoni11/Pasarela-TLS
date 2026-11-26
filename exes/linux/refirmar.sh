#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

PKI_DIR="${1:-$HOME/pki}"

echo "=================================================="
echo "   REFIRMA DE CERTIFICADO PASARELA (NUEVA IP)     "
echo "=================================================="

if [[ ! -f "$PKI_DIR/ca-privado/ca.key" || ! -f "$PKI_DIR/publico/ca.crt" || ! -f "$PKI_DIR/pasarela/pasarela.csr" ]]; then
  echo "[ERROR] Faltan ficheros en $PKI_DIR. Ejecuta primero ./exes/linux/pki_generator.sh"
  exit 1
fi

echo "IPs actuales de este equipo: $(hostname -I)"
read -r -p "Introduce la NUEVA IP de la Pasarela (SAN): " IP_PASARELA
read -r -p "Introduce la IP del Robot UR3e destino (ej. 10.172.21.203): " IP_ROBOT
read -r -p "Introduce el puerto del Robot [30001]: " PUERTO_ROBOT
PUERTO_ROBOT="${PUERTO_ROBOT:-30001}"

cat <<EOF > "$PKI_DIR/pasarela.ext"
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:$IP_PASARELA
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
EOF

echo "[INFO] Refirmando pasarela.crt con la CA (introduce la contraseña de ca.key)..."
openssl x509 -req \
  -in "$PKI_DIR/pasarela/pasarela.csr" \
  -CA "$PKI_DIR/publico/ca.crt" \
  -CAkey "$PKI_DIR/ca-privado/ca.key" \
  -CAserial "$PKI_DIR/ca-privado/ca.srl" -CAcreateserial \
  -days 365 -sha256 \
  -extfile "$PKI_DIR/pasarela.ext" \
  -out "$PKI_DIR/pasarela/pasarela.crt"

openssl verify -CAfile "$PKI_DIR/publico/ca.crt" "$PKI_DIR/pasarela/pasarela.crt"
openssl x509 -in "$PKI_DIR/pasarela/pasarela.crt" -noout -ext subjectAltName

mkdir -p config
python3 - "$PKI_DIR" "$IP_PASARELA" "$IP_ROBOT" "$PUERTO_ROBOT" <<'PYEOF'
import json, os, sys
pki_dir, ip_pas, ip_rob, puerto_rob = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
cfg = {
    "pasarela": {
        "ip": ip_pas,
        "puerto": 3000,
        "ca_cert": os.path.join(pki_dir, "publico", "ca.crt"),
        "cert": os.path.join(pki_dir, "pasarela", "pasarela.crt"),
        "key": os.path.join(pki_dir, "pasarela", "pasarela.key"),
        "handshake_timeout": 10
    },
    "destino": {
        "ip": ip_rob,
        "puerto": puerto_rob
    },
    "autorizacion": {
        "clientes_permitidos": ["cliente-a"]
    },
    "log": {
        "fichero": "pasarela.log"
    }
}
with open("config/config.json", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
print("[OK] config/config.json actualizado.")
PYEOF