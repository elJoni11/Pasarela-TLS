#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "=================================================="
echo "   SETUP DE ENTORNO - PASARELA / CLIENTE UR3e     "
echo "=================================================="
echo "  [1] Configurar este PC como PASARELA"
echo "  [2] Configurar este PC como CLIENTE"
echo "  [3] Configurar AMBOS (Pasarela + Cliente)"
read -r -p "Selecciona una opción (1-3): " MODO

echo "[INFO] Verificando Python 3 y OpenSSL 3..."
if ! command -v python3 >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y python3 python3-venv python3-pip openssl
fi

python3 --version
openssl version

if [[ ! -d ".venv" ]]; then
  echo "[INFO] Creando entorno virtual .venv en $(pwd)..."
  python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip

if [[ "$MODO" == "2" || "$MODO" == "3" ]]; then
  echo "[INFO] Instalando dependencias del cliente (pybullet, numpy)..."
  pip install pybullet numpy
  if [[ -f "requirements.txt" ]]; then
    pip install -r requirements.txt
  fi
fi

if [[ "$MODO" == "1" || "$MODO" == "3" ]]; then
  if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q "Status: active"; then
    echo "[INFO] Abriendo puerto TCP 3000 en UFW..."
    sudo ufw allow 3000/tcp
  fi
fi

echo ""
echo "[OK] Entorno listo. IPs detectadas en este equipo:"
hostname -I