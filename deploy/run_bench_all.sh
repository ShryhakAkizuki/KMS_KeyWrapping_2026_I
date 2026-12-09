#!/usr/bin/env bash
# Ejecuta el banco de pruebas en M1, M2 y M3 y genera el informe agregado.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f config/hosts.env ]] || { echo "Falta config/hosts.env" >&2; exit 1; }
set -a
. config/hosts.env
set +a
: "${KMS_HOST:?Falta KMS_HOST}"
: "${PROV_HOST:?Falta PROV_HOST}"
: "${CLIENT_HOST:?Falta CLIENT_HOST}"
: "${SSH_USER:?Falta SSH_USER}"
REMOTE_DIR=${REMOTE_DIR:-/opt/kmssuite}
[[ "$SSH_USER" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || { echo "SSH_USER inválido" >&2; exit 1; }
[[ "$REMOTE_DIR" =~ ^/[A-Za-z0-9._/-]+$ && "$REMOTE_DIR" != *"/../"* && "$REMOTE_DIR" != */.. ]] \
  || { echo "REMOTE_DIR debe ser una ruta absoluta simple" >&2; exit 1; }

if [[ -z "${PY:-}" ]]; then
  if [[ -x .venv/bin/python ]]; then PY=.venv/bin/python; else PY=python3; fi
fi
HOSTS=("$KMS_HOST" "$PROV_HOST" "$CLIENT_HOST")
for ((i = 0; i < ${#HOSTS[@]}; i++)); do
  for ((j = i + 1; j < ${#HOSTS[@]}; j++)); do
    [[ "${HOSTS[$i]}" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ && "${HOSTS[$j]}" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] \
      || { echo "Dirección de host inválida" >&2; exit 1; }
    [[ "${HOSTS[$i]}" != "${HOSTS[$j]}" ]] \
      || { echo "Los tres hosts deben tener direcciones distintas" >&2; exit 1; }
  done
done

mkdir -p bench/results
HOSTNAMES=()
REMOTE_OUT=""
REMOTE_TARGET=""
cleanup_remote() {
  if [[ -n "$REMOTE_OUT" && -n "$REMOTE_TARGET" ]]; then
    ssh -o BatchMode=yes "$REMOTE_TARGET" "rm -rf -- '$REMOTE_OUT'" >/dev/null 2>&1 || true
  fi
}
trap cleanup_remote EXIT
for host in "${HOSTS[@]}"; do
  target="$SSH_USER@$host"
  [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || { echo "Dirección de host inválida" >&2; exit 1; }
  hostname=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" hostname)
  for previous in "${HOSTNAMES[@]}"; do
    [[ "$hostname" != "$previous" ]] \
      || { echo "Los hosts deben tener nombres distintos (hostname: $hostname)" >&2; exit 1; }
  done
  HOSTNAMES+=("$hostname")
  echo "== benchmark en $host =="
  REMOTE_TARGET=$target
  REMOTE_OUT=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" 'mktemp -d /tmp/kmssuite-bench.XXXXXX')
  [[ "$REMOTE_OUT" =~ ^/tmp/kmssuite-bench\.[A-Za-z0-9]+$ ]] \
    || { echo "Directorio temporal remoto inválido" >&2; exit 1; }
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
    "cd '$REMOTE_DIR' && .venv/bin/python -m kmssuite.bench.run_bench --out '$REMOTE_OUT'"
  scp -q -o BatchMode=yes "$target:$REMOTE_OUT/*.csv" bench/results/
  ssh -o BatchMode=yes "$target" "rm -rf -- '$REMOTE_OUT'"
  REMOTE_OUT=""
  REMOTE_TARGET=""
done
"$PY" -m kmssuite.bench.report --results bench/results
echo "CSV recibidos:"
printf '  %s\n' bench/results/*.csv
