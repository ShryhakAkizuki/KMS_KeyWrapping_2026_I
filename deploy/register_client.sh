#!/usr/bin/env bash
# Registra el cliente en M2 y entrega su KEK a M3 por SSH; no se guarda en el portátil.
set -euo pipefail
cd "$(dirname "$0")/.."
ID=${1:?uso: register_client.sh ID_CLIENTE}
[[ "$ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]] || { echo "id inválido" >&2; exit 1; }
[[ -f config/hosts.env ]] || { echo "Falta config/hosts.env" >&2; exit 1; }
set -a
. config/hosts.env
set +a
REMOTE_DIR=${REMOTE_DIR:-/opt/kmssuite}
[[ -n "${SSH_USER:-}" && -n "${PROV_HOST:-}" && -n "${CLIENT_HOST:-}" ]] \
  || { echo "Faltan SSH_USER, PROV_HOST o CLIENT_HOST en config/hosts.env" >&2; exit 1; }
[[ "$SSH_USER" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || { echo "SSH_USER inválido" >&2; exit 1; }
[[ "$REMOTE_DIR" =~ ^/[A-Za-z0-9._/-]+$ && "$REMOTE_DIR" != *"/../"* && "$REMOTE_DIR" != */.. ]] \
  || { echo "REMOTE_DIR debe ser una ruta absoluta simple" >&2; exit 1; }
for host in "$PROV_HOST" "$CLIENT_HOST"; do
  [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || { echo "Dirección de host inválida" >&2; exit 1; }
done
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
PROV="$SSH_USER@$PROV_HOST"
CLIENT="$SSH_USER@$CLIENT_HOST"

ssh "${SSH_OPTS[@]}" "$PROV" \
  "sudo -u kmssuite bash -c 'set -a; . /etc/kmssuite/prov.env; set +a; cd \"$REMOTE_DIR\" && .venv/bin/python -m kmssuite.prov.registry_cli register \"$ID\" --out /var/lib/kmssuite/prov/$ID.kek'"
ssh "${SSH_OPTS[@]}" "$PROV" \
  "sudo cat /var/lib/kmssuite/prov/$ID.kek && sudo shred -u /var/lib/kmssuite/prov/$ID.kek" \
  | ssh "${SSH_OPTS[@]}" "$CLIENT" \
      "sudo bash -c 'umask 077; cat > /etc/kmssuite/$ID.kek' && sudo chown root:$SSH_USER /etc/kmssuite/$ID.kek && sudo chmod 0640 /etc/kmssuite/$ID.kek"
echo "KEK de '$ID' instalada en $CLIENT_HOST:/etc/kmssuite/$ID.kek y eliminada de $PROV_HOST"
