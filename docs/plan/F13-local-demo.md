# F13 — Demo local de punta a punta (todo en una máquina)

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F01–F12.
**Objetivo:** un script que levanta los tres servicios en `127.0.0.1` con datos temporales y comprueba el flujo completo, incluida la alteración y la passphrase incorrecta. **Si este script no pasa, NO pases a F14** (desplegar en 3 máquinas solo multiplica los problemas).

## Archivo (cópialo tal cual)

```bash
# FILE: scripts/demo_local.sh
#!/usr/bin/env bash
# Demo local: KMS + provisión + AP WPA2 + proxy atacante, todo en 127.0.0.1 con datos temporales.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}
TMP=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT

if [ -f config/selected_prf.env ]; then set -a; . config/selected_prf.env; set +a; fi
export PRF_NAME=${PRF_NAME:-hmac-sha256}
export KMS_DATA_DIR=$TMP/kms KMS_TOKEN=demo-token KMS_PORT=19001 KMS_HOST=127.0.0.1
export PROV_DATA_DIR=$TMP/prov PROV_PORT=19002 REGISTRY_BACKEND=envelope
export WPA_PASSPHRASE="frase de demostracion" WPA_SSID=KmsLab WPA_PORT=19003 WPA_HOST=127.0.0.1
export WPA_PRF=hmac-sha1 LOG_LEVEL=WARNING

ok() { echo "  [OK] $*"; }
fail() { echo "  [FALLO] $*" >&2; exit 1; }

wait_port() {
  "$PY" - "$1" <<'EOF'
import socket, sys, time
port, end = int(sys.argv[1]), time.time() + 10
while time.time() < end:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close(); sys.exit(0)
    except OSError:
        time.sleep(0.2)
sys.exit(1)
EOF
}

echo "== Arrancando servicios (PRF_NAME=$PRF_NAME) =="
"$PY" -m kmssuite.prov.registry_cli register c1 --out "$TMP/c1.kek" >/dev/null
"$PY" -m kmssuite.kms.server & PIDS+=($!)
"$PY" -m kmssuite.prov.server & PIDS+=($!)
"$PY" -m kmssuite.wpa.ap & PIDS+=($!)
"$PY" -m kmssuite.tools.tamper_proxy --listen 19102 --target 127.0.0.1:19002 --mode flip >/dev/null & PIDS+=($!)
for port in 19001 19002 19003 19102; do wait_port "$port" || fail "el puerto $port no abrió"; done
ok "4 puertos escuchando"

echo "== Mini-KMS: cifrado por sobres y rotación =="
echo "contenido secreto $(date +%s)" > "$TMP/in.txt"
"$PY" -m kmssuite.kms.cli put in.txt "$TMP/in.txt" >/dev/null && ok "put (cifrado)"
"$PY" -m kmssuite.kms.cli rotate | grep -q "versión activa = 2" && ok "rotación de KEK a v2"
"$PY" -m kmssuite.kms.cli get in.txt "$TMP/out.txt" >/dev/null
diff -q "$TMP/in.txt" "$TMP/out.txt" >/dev/null && ok "get tras rotar devuelve el original"
grep -q "contenido secreto" "$KMS_DATA_DIR/objects/in.txt.bin" && fail "texto en claro en disco" || ok "el archivo en disco está cifrado"

echo "== Provisión de claves =="
"$PY" -m kmssuite.prov.client --host 127.0.0.1 --port 19002 --client-id c1 --kek-file "$TMP/c1.kek" --msg hola | grep -q "ECO: hola" \
  && ok "sesión AES-GCM directa" || fail "sesión directa"
set +e
"$PY" -m kmssuite.prov.client --host 127.0.0.1 --port 19102 --client-id c1 --kek-file "$TMP/c1.kek" --msg hola >/dev/null 2>&1
code=$?
set -e
[ "$code" -eq 3 ] && ok "clave alterada por el atacante => RECHAZADA (código 3)" || fail "la alteración no se rechazó (código $code)"

echo "== Handshake tipo WPA2 =="
"$PY" -m kmssuite.wpa.supplicant | grep -q "HANDSHAKE OK" && ok "handshake con la passphrase correcta"
set +e
WPA_PASSPHRASE="otra frase distinta" "$PY" -m kmssuite.wpa.supplicant >/dev/null 2>&1
code=$?
set -e
[ "$code" -eq 3 ] && ok "passphrase incorrecta => handshake FALLIDO (código 3)" || fail "passphrase incorrecta no falló (código $code)"

echo; echo "DEMO LOCAL: TODO OK"
```

Después de crearlo: `chmod +x scripts/demo_local.sh`.

## Verificación
```bash
bash -n scripts/demo_local.sh && echo sintaxis-ok
make demo-local 2>&1 | tail -25
```
Debe terminar con `DEMO LOCAL: TODO OK` y 9 líneas `[OK]`. Los avisos `terminada: ConnectionError` al arrancar son normales (es el sondeo de puertos); también lo son `RECHAZÓ la clave (icv)` y `MIC inválido en msg2`, porque son las pruebas de rechazo. Si falla, el mensaje `[FALLO]` indica el paso; revisa solo ese módulo.

## Al terminar
Marca F13 `[x]` y commit `F13: demo local`.
