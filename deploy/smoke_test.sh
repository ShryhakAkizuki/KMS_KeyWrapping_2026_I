#!/usr/bin/env bash
# Prueba de humo desde M3. Uso: bash deploy/smoke_test.sh [ID_CLIENTE]
set -uo pipefail
cd "$(dirname "$0")/.."
ID=${1:-c1}
PY=${PY:-.venv/bin/python}
ENV_PATH=${SMOKE_ENV:-/etc/kmssuite/client.env}
if [[ ! -f "$ENV_PATH" ]]; then
  echo "No existe la configuración del cliente: $ENV_PATH" >&2
  exit 1
fi
set -a
. "$ENV_PATH"
set +a
: "${KMS_HOST:?Falta KMS_HOST en la configuración}"
: "${KMS_PORT:?Falta KMS_PORT en la configuración}"
: "${KMS_TOKEN:?Falta KMS_TOKEN en la configuración}"
: "${PROV_HOST:?Falta PROV_HOST en la configuración}"
: "${PROV_PORT:?Falta PROV_PORT en la configuración}"
: "${WPA_HOST:?Falta WPA_HOST en la configuración}"
: "${WPA_PORT:?Falta WPA_PORT en la configuración}"
KEK="${KEK_DIR:-/etc/kmssuite}/$ID.kek"
PROXY_PORT=${PROXY_PORT:-9102}
TMP=$(mktemp -d)
PROXY_PID=""
DUMP_PID=""
cleanup() {
  if [[ -n "$PROXY_PID" ]]; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  if [[ -n "$DUMP_PID" ]]; then
    sudo kill "$DUMP_PID" 2>/dev/null || true
    wait "$DUMP_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT
PASS=0
FAIL=0
SKIP=0

ok() { echo "  [OK] $1"; PASS=$((PASS + 1)); }
bad() { echo "  [FALLO] $1"; FAIL=$((FAIL + 1)); }
check() {
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi
}
expect_code() {
  local name=$1 want=$2 got
  shift 2
  if "$@" >/dev/null 2>&1; then got=0; else got=$?; fi
  if [[ "$got" -eq "$want" ]]; then
    ok "$name"
  else
    bad "$name (código $got, esperado $want)"
  fi
}
port_open() {
  "$PY" - "$1" "$2" <<'PY'
import socket
import sys

try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3).close()
except OSError:
    sys.exit(1)
PY
}
kms_roundtrip() {
  local id="smoke-$$"
  printf 'datos de prueba %s\n' "$RANDOM" > "$TMP/in.txt"
  "$PY" -m kmssuite.kms.cli put "$id" "$TMP/in.txt" --overwrite \
    && "$PY" -m kmssuite.kms.cli rotate \
    && "$PY" -m kmssuite.kms.cli get "$id" "$TMP/out.txt" \
    && cmp -s "$TMP/in.txt" "$TMP/out.txt"
}
prov_roundtrip() {
  "$PY" -m kmssuite.prov.client --host "$PROV_HOST" --port "$PROV_PORT" \
    --client-id "$ID" --kek-file "$KEK" --msg hola | grep -q 'ECO: hola'
}

echo "== Conectividad =="
check "M1 Mini-KMS $KMS_HOST:$KMS_PORT" port_open "$KMS_HOST" "$KMS_PORT"
check "M2 Provisión $PROV_HOST:$PROV_PORT" port_open "$PROV_HOST" "$PROV_PORT"
check "M2 AP WPA2 $WPA_HOST:$WPA_PORT" port_open "$WPA_HOST" "$WPA_PORT"

echo "== Mini-KMS (cifrar, rotar, descifrar) =="
check "put + rotate + get devuelve el original" kms_roundtrip

echo "== Provisión de claves =="
if [[ -f "$KEK" ]]; then
  check "sesión AES-GCM con clave envuelta" prov_roundtrip
else
  bad "no existe la KEK del cliente: $KEK"
fi

echo "== Handshake tipo WPA2 =="
check "handshake con la passphrase correcta" \
  bash -c '"$1" -m kmssuite.wpa.supplicant | grep -q "HANDSHAKE OK"' _ "$PY"
expect_code "passphrase incorrecta => falla (código 3)" 3 \
  env WPA_PASSPHRASE="passphrase equivocada" "$PY" -m kmssuite.wpa.supplicant

echo "== Proxy de prueba (alteración de la clave envuelta) =="
"$PY" -m kmssuite.tools.tamper_proxy --listen "$PROXY_PORT" \
  --target "$PROV_HOST:$PROV_PORT" --mode flip >/dev/null 2>&1 &
PROXY_PID=$!
sleep 1
check "proxy de prueba escuchando" port_open 127.0.0.1 "$PROXY_PORT"
if [[ -f "$KEK" ]]; then
  expect_code "clave alterada => RECHAZADA (código 3)" 3 \
    "$PY" -m kmssuite.prov.client --host 127.0.0.1 --port "$PROXY_PORT" \
      --client-id "$ID" --kek-file "$KEK" --msg hola
else
  bad "no se puede probar la alteración sin la KEK"
fi
kill "$PROXY_PID" 2>/dev/null || true
wait "$PROXY_PID" 2>/dev/null || true
PROXY_PID=""

echo "== Captura de red: la clave de sesión no viaja en claro =="
if sudo -n true 2>/dev/null && command -v tcpdump >/dev/null 2>&1; then
  PCAP="$TMP/smoke.pcap"
  sudo tcpdump -i any -U -w "$PCAP" "tcp port $PROV_PORT" >/dev/null 2>&1 &
  DUMP_PID=$!
  sleep 2
  OUT=$("$PY" -m kmssuite.prov.client --host "$PROV_HOST" --port "$PROV_PORT" \
    --client-id "$ID" --kek-file "$KEK" --msg hola --debug-print-key 2>&1)
  sleep 2
  sudo kill "$DUMP_PID" 2>/dev/null || true
  wait "$DUMP_PID" 2>/dev/null || true
  DUMP_PID=""
  sudo chown "$(id -u):$(id -g)" "$PCAP"
  chmod 600 "$PCAP"
  if sudo test -s "$PCAP" && grep -aq '"wrapped"' "$PCAP"; then
    ok "la captura contiene tráfico con la clave envuelta visible"
  else
    bad "la captura no contiene el tráfico esperado"
  fi
  KEYHEX=$(printf '%s\n' "$OUT" | sed -n 's/^SESSION_KEY_HEX=//p')
  if [[ ${#KEYHEX} -eq 64 ]]; then
    check "la clave de sesión NO aparece en la captura" \
      "$PY" -m kmssuite.tools.pcap_scan "$PCAP" "$KEYHEX"
  else
    bad "no se pudo obtener la clave para verificar la captura"
  fi
else
  echo "  [OMITIDO] se requieren sudo sin contraseña y tcpdump"
  SKIP=$((SKIP + 2))
fi

echo
echo "SMOKE: $PASS OK, $FAIL FALLOS, $SKIP OMITIDAS"
[[ "$FAIL" -eq 0 ]]
