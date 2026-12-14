#!/usr/bin/env bash
# Demo local: KMS + provisión + AP WPA2 + proxy, todo en loopback y datos temporales.
# DEPRECCADO (MOD-2/2.5): usar `python scripts/demo_local.py` (o `make demo-local-py`).
# Se mantiene solo para el flujo WSL; se eliminará en v0.2.0 con anuncio (ver PLAN_MODERNIZACION).
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -z "${PY:-}" ]]; then
  if [[ -x .venv/bin/python ]]; then
    PY=.venv/bin/python
  elif command -v python3 >/dev/null 2>&1; then
    PY=python3
  else
    echo "No se encontró Python; configura PY o crea .venv." >&2
    exit 1
  fi
fi

TMP=$(mktemp -d)
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

if [[ -f config/selected_prf.env ]]; then
  set -a
  . config/selected_prf.env
  set +a
fi
export PRF_NAME=${PRF_NAME:-hmac-sha256}
export KMS_DATA_DIR="$TMP/kms" KMS_TOKEN=demo-token KMS_PORT=19001 KMS_HOST=127.0.0.1
export PROV_DATA_DIR="$TMP/prov" PROV_PORT=19002 REGISTRY_BACKEND=envelope
export WPA_PASSPHRASE="frase de demostracion" WPA_SSID=KmsLab WPA_PORT=19003 WPA_HOST=127.0.0.1
export WPA_PRF=hmac-sha1 LOG_LEVEL=WARNING

ok() { echo "  [OK] $*"; }
fail() { echo "  [FALLO] $*" >&2; exit 1; }

wait_port() {
  "$PY" - "$1" <<'PY'
import socket
import sys
import time

port, end = int(sys.argv[1]), time.time() + 10
while time.time() < end:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        sys.exit(0)
    except OSError:
        time.sleep(0.2)
sys.exit(1)
PY
}

echo "== Arrancando servicios (PRF_NAME=$PRF_NAME) =="
"$PY" -m kmssuite.prov.registry_cli register c1 --out "$TMP/c1.kek" >/dev/null
"$PY" -m kmssuite.kms.server & PIDS+=("$!")
"$PY" -m kmssuite.prov.server & PIDS+=("$!")
"$PY" -m kmssuite.wpa.ap & PIDS+=("$!")
"$PY" -m kmssuite.tools.tamper_proxy --listen 19102 --target 127.0.0.1:19002 --mode flip >/dev/null &
PIDS+=("$!")
for port in 19001 19002 19003 19102; do
  wait_port "$port" || fail "el puerto $port no abrió"
done
ok "4 puertos escuchando"

echo "== Mini-KMS: cifrado por sobres y rotación =="
printf 'contenido secreto %s\n' "$(date +%s)" > "$TMP/in.txt"
if "$PY" -m kmssuite.kms.cli put in.txt "$TMP/in.txt" >/dev/null; then
  ok "put (cifrado)"
else
  fail "put del Mini-KMS"
fi
"$PY" -m kmssuite.kms.cli rotate >/dev/null
"$PY" -m kmssuite.kms.cli status > "$TMP/status.txt"
if grep -q "'active_version': 2" "$TMP/status.txt"; then
  ok "rotación de KEK a v2"
else
  fail "la KEK no llegó a la versión 2"
fi
"$PY" -m kmssuite.kms.cli get in.txt "$TMP/out.txt" >/dev/null
if cmp -s "$TMP/in.txt" "$TMP/out.txt"; then
  ok "get tras rotar devuelve el original"
else
  fail "get tras rotar no devolvió el original"
fi
if [[ -f "$KMS_DATA_DIR/objects/in.txt.bin" ]] \
  && ! grep -Fq "contenido secreto" "$KMS_DATA_DIR/objects/in.txt.bin"; then
  ok "el archivo en disco está cifrado"
else
  fail "el archivo en disco no está cifrado"
fi

echo "== Provisión de claves =="
"$PY" -m kmssuite.prov.client --host 127.0.0.1 --port 19002 --client-id c1 \
  --kek-file "$TMP/c1.kek" --msg hola | grep -q "ECO: hola" \
  && ok "sesión AES-GCM directa" || fail "sesión directa"
set +e
"$PY" -m kmssuite.prov.client --host 127.0.0.1 --port 19102 --client-id c1 \
  --kek-file "$TMP/c1.kek" --msg hola >/dev/null 2>&1
code=$?
set -e
[[ "$code" -eq 3 ]] \
  && ok "clave alterada => RECHAZADA (código 3)" \
  || fail "la alteración no se rechazó (código $code)"

echo "== Handshake tipo WPA2 =="
if "$PY" -m kmssuite.wpa.supplicant | grep -q "HANDSHAKE OK"; then
  ok "handshake con la passphrase correcta"
else
  fail "handshake con la passphrase correcta"
fi
set +e
WPA_PASSPHRASE="otra frase distinta" "$PY" -m kmssuite.wpa.supplicant >/dev/null 2>&1
code=$?
set -e
[[ "$code" -eq 3 ]] \
  && ok "passphrase incorrecta => handshake FALLIDO (código 3)" \
  || fail "passphrase incorrecta no falló (código $code)"

echo
echo "DEMO LOCAL: TODO OK"
