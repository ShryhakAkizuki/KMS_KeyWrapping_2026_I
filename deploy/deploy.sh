#!/usr/bin/env bash
# Uso (desde el portátil): bash deploy/deploy.sh {kms|prov|client}
set -euo pipefail
cd "$(dirname "$0")/.."
ROLE=${1:?uso: deploy.sh kms|prov|client}
[[ -f config/hosts.env ]] || { echo "Falta config/hosts.env (copia config/hosts.example.env)" >&2; exit 1; }
[[ -f config/secrets.env ]] || { echo "Falta config/secrets.env (copia config/secrets.example.env)" >&2; exit 1; }
set -a
. config/hosts.env
. config/secrets.env
[[ ! -f config/selected_prf.env ]] || . config/selected_prf.env
set +a

PRF_NAME=${PRF_NAME:-hmac-sha256}
REMOTE_DIR=${REMOTE_DIR:-/opt/kmssuite}
WPA_SSID=${WPA_SSID:-KmsLab}
for name in KMS_HOST PROV_HOST CLIENT_HOST SSH_USER; do
  [[ -n "${!name:-}" ]] || { echo "Falta $name en config/hosts.env" >&2; exit 1; }
done
[[ "$SSH_USER" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || { echo "SSH_USER inválido" >&2; exit 1; }
[[ "$REMOTE_DIR" =~ ^/[A-Za-z0-9._/-]+$ && "$REMOTE_DIR" != *"/../"* && "$REMOTE_DIR" != */.. ]] \
  || { echo "REMOTE_DIR debe ser una ruta absoluta simple" >&2; exit 1; }

for name in KMS_TOKEN WPA_PASSPHRASE WPA_SSID; do
  value=${!name:-}
  [[ "$value" =~ ^[A-Za-z0-9\ ._:@+=-]+$ ]] \
    || { echo "$name contiene caracteres no permitidos" >&2; exit 1; }
done
[[ "$KMS_TOKEN" != "CAMBIAME" ]] || { echo "Cambia KMS_TOKEN en config/secrets.env" >&2; exit 1; }
[[ "$WPA_PASSPHRASE" != *CAMBIAME* ]] \
  || { echo "Cambia WPA_PASSPHRASE en config/secrets.env" >&2; exit 1; }
[[ ${#WPA_PASSPHRASE} -ge 8 && ${#WPA_PASSPHRASE} -le 63 ]] \
  || { echo "WPA_PASSPHRASE debe medir 8-63 caracteres" >&2; exit 1; }
[[ ${#WPA_SSID} -ge 1 && ${#WPA_SSID} -le 32 ]] \
  || { echo "WPA_SSID debe medir 1-32 caracteres" >&2; exit 1; }

case "$ROLE" in
  kms) HOST=$KMS_HOST ;;
  prov) HOST=$PROV_HOST ;;
  client) HOST=$CLIENT_HOST ;;
  *) echo "rol desconocido: $ROLE" >&2; exit 1 ;;
esac
[[ "$HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || { echo "Dirección de host inválida" >&2; exit 1; }
TARGET="$SSH_USER@$HOST"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

ENVFILE=$(mktemp)
trap 'rm -f "$ENVFILE"' EXIT
case "$ROLE" in
  kms)
    cat > "$ENVFILE" <<EOF
PRF_NAME="$PRF_NAME"
KMS_DATA_DIR="/var/lib/kmssuite/kms"
KMS_TOKEN="$KMS_TOKEN"
KMS_PORT="9001"
KMS_BIND="0.0.0.0"
LOG_LEVEL="INFO"
EOF
    ;;
  prov)
    cat > "$ENVFILE" <<EOF
PRF_NAME="$PRF_NAME"
PROV_DATA_DIR="/var/lib/kmssuite/prov"
REGISTRY_BACKEND="envelope"
PROV_PORT="9002"
PROV_BIND="0.0.0.0"
WPA_PASSPHRASE="$WPA_PASSPHRASE"
WPA_SSID="$WPA_SSID"
WPA_PORT="9003"
WPA_BIND="0.0.0.0"
WPA_PRF="hmac-sha1"
LOG_LEVEL="INFO"
EOF
    ;;
  client)
    cat > "$ENVFILE" <<EOF
PRF_NAME="$PRF_NAME"
KMS_HOST="$KMS_HOST"
KMS_PORT="9001"
KMS_TOKEN="$KMS_TOKEN"
PROV_HOST="$PROV_HOST"
PROV_PORT="9002"
WPA_HOST="$PROV_HOST"
WPA_PORT="9003"
WPA_PASSPHRASE="$WPA_PASSPHRASE"
WPA_SSID="$WPA_SSID"
WPA_PRF="hmac-sha1"
LOG_LEVEL="INFO"
EOF
    ;;
esac

echo "== [$ROLE] copiando el repo a $TARGET:$REMOTE_DIR =="
ssh "${SSH_OPTS[@]}" "$TARGET" "sudo mkdir -p '$REMOTE_DIR' && sudo chown '$SSH_USER' '$REMOTE_DIR'"
rsync -az -e "ssh ${SSH_OPTS[*]}" \
  --exclude .git --exclude .venv --exclude data --exclude '__pycache__' --exclude '*.egg-info' \
  --exclude 'config/*.env' --exclude '*.kek' --exclude '*.pcap' --exclude 'bench/results' \
  ./ "$TARGET:$REMOTE_DIR/"
scp "${SSH_OPTS[@]}" -q "$ENVFILE" "$TARGET:/tmp/kmssuite-$ROLE.env"

echo "== [$ROLE] aprovisionando el host =="
ssh "${SSH_OPTS[@]}" "$TARGET" "sudo bash '$REMOTE_DIR/deploy/provision_host.sh' '$ROLE' '$REMOTE_DIR' '$SSH_USER'"
echo "== [$ROLE] listo =="
