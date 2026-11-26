#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ -d ".venv" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

if [[ ! -f "config/config.json" ]]; then
  echo "[ERROR] No existe config/config.json. Ejecuta primero ./exes/linux/refirmar.sh"
  exit 1
fi

echo "[INFO] Lanzando Pasarela TLS 1.3..."
python3 src/pasarela.py --config config/config.json