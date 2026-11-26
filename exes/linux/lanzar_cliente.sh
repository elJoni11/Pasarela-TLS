#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

PKI_DIR="${1:-$HOME/pki}"

if [[ -d ".venv" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

read -r -p "¿Quieres actualizar la IP de la pasarela en config/robots.json antes de arrancar? (s/N): " RESP
if [[ "$RESP" =~ ^[sS]$ ]]; then
  read -r -p "Nueva IP de la Pasarela (ej. 10.172.21.30): " IP_PAS
  mkdir -p config
  python3 - "$PKI_DIR" "$IP_PAS" <<'PYEOF'
import json, os, sys
pki_dir, ip_pas = sys.argv[1], sys.argv[2]
cfg = [{
    "id": 0,
    "ip": ip_pas,
    "puerto": 3000,
    "tipo": "primaria",
    "ca_cert": os.path.join(pki_dir, "publico", "ca.crt"),
    "cert": os.path.join(pki_dir, "cliente-a", "cliente-a.crt"),
    "key": os.path.join(pki_dir, "cliente-a", "cliente-a.key"),
    "base_pos": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
}]
with open("config/robots.json", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=4)
print("[OK] config/robots.json actualizado.")
PYEOF
fi

python3 src/cliente.py