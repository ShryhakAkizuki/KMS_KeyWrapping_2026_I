# F15 — Verificación final, banco de pruebas en las 3 máquinas y README

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F14 desplegada (servicios activos en M1 y M2, cliente listo en M3, cliente `c1` registrado con `deploy/register_client.sh c1`).
**Objetivo:** (1) prueba de humo entre las tres máquinas, incluyendo la demo de alteración y la captura de red; (2) correr el banco de pruebas en las tres, elegir la PRF y redesplegar; (3) README y etiqueta de versión.

## Paso 1 — Prueba de humo (se ejecuta EN M3)
Crea los dos archivos, súbelos con `make deploy-client` y ejecuta desde el portátil:
```bash
ssh deploy@IP_M3 'cd /opt/kmssuite && bash deploy/smoke_test.sh c1'
```
Resultado esperado: todas las líneas `[OK]` y `SMOKE: 11 OK, 0 FALLOS`. Si algún `[FALLO]` aparece, corrige SOLO ese servicio (la línea dice cuál). Si el agente no tiene SSH, el usuario ejecuta el comando y pega la salida.

```bash
# FILE: deploy/smoke_test.sh
#!/usr/bin/env bash
# Prueba de humo desde M3 (cliente). Uso: bash deploy/smoke_test.sh [ID_CLIENTE]
# Variables opcionales (para pruebas locales): SMOKE_ENV, KEK_DIR, PROXY_PORT
set -uo pipefail
cd "$(dirname "$0")/.."
ID=${1:-c1}
PY=${PY:-.venv/bin/python}
set -a; . "${SMOKE_ENV:-/etc/kmssuite/client.env}"; set +a
KEK="${KEK_DIR:-/etc/kmssuite}/$ID.kek"
PROXY_PORT=${PROXY_PORT:-9102}
TMP=$(mktemp -d); PROXY_PID=""
cleanup() { [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null; rm -rf "$TMP"; }
trap cleanup EXIT
PASS=0; FAIL=0

ok()   { echo "  [OK] $1"; PASS=$((PASS+1)); }
bad()  { echo "  [FALLO] $1"; FAIL=$((FAIL+1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
expect_code() { local name=$1 want=$2; shift 2; "$@" >/dev/null 2>&1; local got=$?; if [ "$got" -eq "$want" ]; then ok "$name"; else bad "$name (código $got, esperado $want)"; fi; }

port_open() {
  "$PY" - "$1" "$2" <<'EOF'
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3).close()
except OSError:
    sys.exit(1)
EOF
}

kms_roundtrip() {
  local id="smoke-$$"
  echo "datos de prueba $RANDOM" > "$TMP/in.txt"
  "$PY" -m kmssuite.kms.cli put "$id" "$TMP/in.txt" --overwrite &&
  "$PY" -m kmssuite.kms.cli rotate &&
  "$PY" -m kmssuite.kms.cli get "$id" "$TMP/out.txt" &&
  cmp -s "$TMP/in.txt" "$TMP/out.txt"
}

echo "== Conectividad =="
check "M1 Mini-KMS  $KMS_HOST:$KMS_PORT" port_open "$KMS_HOST" "$KMS_PORT"
check "M2 Provisión $PROV_HOST:$PROV_PORT" port_open "$PROV_HOST" "$PROV_PORT"
check "M2 AP WPA2   $WPA_HOST:$WPA_PORT" port_open "$WPA_HOST" "$WPA_PORT"

echo "== Mini-KMS (cifrar, rotar, descifrar) =="
check "put + rotate + get devuelve el original" kms_roundtrip

echo "== Provisión de claves =="
check "sesión AES-GCM con clave envuelta" bash -c "$PY -m kmssuite.prov.client --host $PROV_HOST --port $PROV_PORT --client-id $ID --kek-file $KEK --msg hola | grep -q 'ECO: hola'"

echo "== Handshake tipo WPA2 =="
check "handshake con la passphrase correcta" bash -c "$PY -m kmssuite.wpa.supplicant | grep -q 'HANDSHAKE OK'"
expect_code "passphrase incorrecta => falla (código 3)" 3 env WPA_PASSPHRASE="passphrase equivocada" "$PY" -m kmssuite.wpa.supplicant

echo "== Atacante en medio (alteración de la clave envuelta) =="
"$PY" -m kmssuite.tools.tamper_proxy --listen "$PROXY_PORT" --target "$PROV_HOST:$PROV_PORT" --mode flip >/dev/null 2>&1 &
PROXY_PID=$!; sleep 1
check "proxy atacante escuchando" port_open 127.0.0.1 "$PROXY_PORT"
expect_code "clave alterada => RECHAZADA (código 3)" 3 "$PY" -m kmssuite.prov.client --host 127.0.0.1 --port "$PROXY_PORT" --client-id "$ID" --kek-file "$KEK" --msg hola
kill "$PROXY_PID" 2>/dev/null; PROXY_PID=""

echo "== Captura de red: la clave de sesión no viaja en claro =="
if sudo -n true 2>/dev/null && command -v tcpdump >/dev/null; then
  PCAP=/tmp/kmssuite-smoke.pcap
  sudo rm -f "$PCAP"
  sudo tcpdump -i any -U -w "$PCAP" "tcp port $PROV_PORT" >/dev/null 2>&1 &
  DUMP_PID=$!
  sleep 2
  OUT=$("$PY" -m kmssuite.prov.client --host "$PROV_HOST" --port "$PROV_PORT" --client-id "$ID" --kek-file "$KEK" --msg hola --debug-print-key 2>&1)
  KEYHEX=$(echo "$OUT" | sed -n 's/^SESSION_KEY_HEX=//p')
  sleep 2; sudo kill "$DUMP_PID" 2>/dev/null; wait "$DUMP_PID" 2>/dev/null; sleep 1
  sudo chmod 644 "$PCAP"
  if [ ${#KEYHEX} -eq 64 ] && grep -aq '"wrapped"' "$PCAP"; then ok "la captura contiene el tráfico (clave envuelta visible)"; else bad "la captura no contiene el tráfico esperado"; fi
  check "la clave de sesión NO aparece en la captura" "$PY" -m kmssuite.tools.pcap_scan "$PCAP" "$KEYHEX"
  sudo rm -f "$PCAP"
else
  echo "  [OMITIDO] sin sudo -n o sin tcpdump: instala tcpdump y habilita sudo sin contraseña"
fi

echo; echo "SMOKE: $PASS OK, $FAIL FALLOS"
[ "$FAIL" -eq 0 ]
```

## Paso 2 — Banco de pruebas en las tres máquinas, elección de PRF y redespliegue
Con los servicios desplegados y las máquinas sin otra carga:
```bash
chmod +x deploy/*.sh
bash deploy/run_bench_all.sh        # corre el bench en M1, M2 y M3, trae los CSV y genera el informe
git diff --stat config/selected_prf.env docs/BENCH_REPORT.md
make deploy-all                     # redespliega con la PRF recomendada
bash deploy/register_client.sh c2   # (opcional) otro cliente, para comprobar el registro tras el redespliegue
ssh deploy@IP_M3 'cd /opt/kmssuite && bash deploy/smoke_test.sh c1'
```
Nota: el KMS ya creado conserva la PRF con la que nació (se guarda en su `state.json`); el cambio aplica a datos y servicios nuevos. Es el comportamiento esperado, no lo "arregles".

```bash
# FILE: deploy/run_bench_all.sh
#!/usr/bin/env bash
# Uso (desde el portátil): bash deploy/run_bench_all.sh
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . config/hosts.env; set +a
REMOTE_DIR=${REMOTE_DIR:-/opt/kmssuite}
PY=${PY:-.venv/bin/python}
mkdir -p bench/results
for HOST in "$KMS_HOST" "$PROV_HOST" "$CLIENT_HOST"; do
  T="$SSH_USER@$HOST"
  echo "== bench en $HOST =="
  ssh -o BatchMode=yes "$T" "cd '$REMOTE_DIR' && rm -rf /tmp/kmssuite-bench && .venv/bin/python -m kmssuite.bench.run_bench --out /tmp/kmssuite-bench"
  scp -q -o BatchMode=yes "$T:/tmp/kmssuite-bench/*.csv" bench/results/
done
"$PY" -m kmssuite.bench.report
ls bench/results
```

## Paso 3 — README del repo (copia tal cual)

```markdown
# FILE: README.md
# kmssuite — gestión segura del ciclo de vida de claves

Proyecto de Criptografía: tres servicios + un banco de pruebas en un solo repositorio.

| Servicio | Qué demuestra |
|---|---|
| **Mini-KMS** | Cifrado por sobres: DEK por archivo (AES-GCM) envuelta con una KEK maestra (AES Key Wrap, RFC 3394); rotación de KEK sin recifrar datos |
| **Provisión de claves** | Entrega de claves de sesión por red no confiable: el atacante solo ve la clave envuelta y cualquier alteración se rechaza por el ICV |
| **Handshake tipo WPA2** | PMK → PTK (KCK/KEK/TK) con una PRF, MIC en cada mensaje, GTK envuelta |
| **Banco de pruebas** | Mide hmac-sha1, hmac-sha256 y hkdf-sha256 en las tres etapas (`docs/BENCH_REPORT.md`) |

## Uso rápido (una máquina)
    make venv && make test && make demo-local

## Despliegue en 3 máquinas
M1 `kms` (9001) · M2 `prov` (9002 provisión, 9003 AP) · M3 `client` (clientes, proxy atacante, tcpdump, bench).
1. `cp config/hosts.example.env config/hosts.env` y `cp config/secrets.example.env config/secrets.env`; edítalos.
2. `make deploy-kms deploy-prov deploy-client`
3. `bash deploy/register_client.sh c1`
4. `ssh USUARIO@IP_M3 'cd /opt/kmssuite && bash deploy/smoke_test.sh c1'`

## Estructura
`src/kmssuite/{common,kms,prov,wpa,bench,tools}` · `tests/` · `deploy/` · `scripts/` · `docs/`

## Limitaciones
Transporte sin cifrar a propósito (la demo muestra que solo viaja la clave envuelta); token del KMS de laboratorio; no es un KMS de producción.
```

## Verificación final (checklist de aceptación — todo debe cumplirse)
1. `make test` ⇒ toda la suite en verde (65 pruebas).
2. `make demo-local` ⇒ `DEMO LOCAL: TODO OK`.
3. `bash -n deploy/*.sh scripts/*.sh` sin errores.
4. En M1 y M2, `systemctl is-active` ⇒ `active` para los 3 servicios.
5. `smoke_test.sh` en M3 ⇒ `0 FALLOS`.
6. `docs/BENCH_REPORT.md` existe con tablas de las 3 máquinas y `config/selected_prf.env` contiene `PRF_NAME=...`.
7. `git status` limpio; `grep -rn "KMS_TOKEN=\|WPA_PASSPHRASE=" --include=* . | grep -v example | grep -v "^./deploy\|^./scripts\|^./docs"` no muestra secretos reales; `config/hosts.env` y `config/secrets.env` NO están versionados (`git ls-files config`).
8. `docs/API.md` lista todas las funciones públicas de las fases F02–F12.

## Al terminar
Marca F15 `[x]`, rellena "Notas" en `PROGRESS.md` con cualquier desviación, `git add -A && git commit -m "F15: verificacion final y README" && git tag v0.1.0`.
