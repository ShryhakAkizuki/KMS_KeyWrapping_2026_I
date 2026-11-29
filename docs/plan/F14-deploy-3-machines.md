# F14 — Despliegue en 3 máquinas

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F13 pasando.
**Objetivo:** scripts que, desde tu portátil (donde está el repo), despliegan por SSH:
- **M1 `kms`** → Mini-KMS (systemd, puerto 9001)
- **M2 `prov`** → Provisión (9002) + AP WPA2 (9003) (systemd)
- **M3 `client`** → clientes, proxy atacante, `tcpdump` y banco de pruebas (sin servicio)

## Requisitos previos en las 3 máquinas (comprobar a mano, el agente no puede hacerlo)
- Debian/Ubuntu/Raspberry Pi OS con `apt`, Python ≥ 3.10 (`python3 --version`).
- Un usuario con SSH por clave y `sudo` **sin contraseña** (el mismo en las tres, ej. `deploy`). Probar: `ssh deploy@IP 'sudo -n true && echo ok'`.
- Las tres se ven por red en los puertos 9001, 9002, 9003 (y 9102 solo dentro de M3).
- **Nombres de host distintos** (`hostnamectl`), porque el banco de pruebas guarda un CSV por nombre de host.
- Si el agente no puede conectar por SSH: **detente** y pide al usuario que ejecute los scripts (están pensados para eso).

## Pasos
1. Crear `config/hosts.env` y `config/secrets.env` copiando los `*.example.env` (F01) con valores reales. El agente NO inventa IPs: si no existen, se detiene y las pide.
2. Crear los archivos de abajo.
3. `chmod +x deploy/*.sh`.
4. Validar sintaxis: `bash -n deploy/*.sh`.
5. Desplegar en este orden: `make deploy-kms`, `make deploy-prov`, `make deploy-client`.
6. Registrar el cliente: `bash deploy/register_client.sh c1`.
7. `make smoke` (F15).

## Archivos (cópialos tal cual)

```ini
# FILE: deploy/systemd/kmssuite-kms.service
[Unit]
Description=kmssuite Mini-KMS
After=network-online.target
Wants=network-online.target

[Service]
User=kmssuite
Group=kmssuite
EnvironmentFile=/etc/kmssuite/kms.env
WorkingDirectory=@REMOTE_DIR@
ExecStart=@REMOTE_DIR@/.venv/bin/python -m kmssuite.kms.server
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/kmssuite

[Install]
WantedBy=multi-user.target
```

```ini
# FILE: deploy/systemd/kmssuite-prov.service
[Unit]
Description=kmssuite servicio de provision de claves
After=network-online.target
Wants=network-online.target

[Service]
User=kmssuite
Group=kmssuite
EnvironmentFile=/etc/kmssuite/prov.env
WorkingDirectory=@REMOTE_DIR@
ExecStart=@REMOTE_DIR@/.venv/bin/python -m kmssuite.prov.server
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/kmssuite

[Install]
WantedBy=multi-user.target
```

```ini
# FILE: deploy/systemd/kmssuite-wpa-ap.service
[Unit]
Description=kmssuite AP handshake tipo WPA2
After=network-online.target
Wants=network-online.target

[Service]
User=kmssuite
Group=kmssuite
EnvironmentFile=/etc/kmssuite/prov.env
WorkingDirectory=@REMOTE_DIR@
ExecStart=@REMOTE_DIR@/.venv/bin/python -m kmssuite.wpa.ap
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

```bash
# FILE: deploy/deploy.sh
#!/usr/bin/env bash
# Uso (desde el portátil): bash deploy/deploy.sh {kms|prov|client}
set -euo pipefail
cd "$(dirname "$0")/.."
ROLE=${1:?uso: deploy.sh kms|prov|client}
[ -f config/hosts.env ] || { echo "Falta config/hosts.env (copia config/hosts.example.env)" >&2; exit 1; }
[ -f config/secrets.env ] || { echo "Falta config/secrets.env (copia config/secrets.example.env)" >&2; exit 1; }
set -a; . config/hosts.env; . config/secrets.env
[ -f config/selected_prf.env ] && . config/selected_prf.env
set +a
PRF_NAME=${PRF_NAME:-hmac-sha256}
REMOTE_DIR=${REMOTE_DIR:-/opt/kmssuite}
WPA_SSID=${WPA_SSID:-KmsLab}

# Los secretos van entre comillas dentro de archivos .env: solo caracteres seguros.
for v in KMS_TOKEN WPA_PASSPHRASE WPA_SSID; do
  [[ "${!v}" =~ ^[A-Za-z0-9\ ._:@+=-]+$ ]] || { echo "$v contiene caracteres no permitidos (usa letras, números y . _ : @ + = - espacio)" >&2; exit 1; }
done
[ "$KMS_TOKEN" != "CAMBIAME" ] || { echo "Cambia KMS_TOKEN en config/secrets.env" >&2; exit 1; }
[ ${#WPA_PASSPHRASE} -ge 8 ] && [ ${#WPA_PASSPHRASE} -le 63 ] || { echo "WPA_PASSPHRASE debe medir 8-63 caracteres" >&2; exit 1; }

case "$ROLE" in
  kms) HOST=$KMS_HOST ;;
  prov) HOST=$PROV_HOST ;;
  client) HOST=$CLIENT_HOST ;;
  *) echo "rol desconocido: $ROLE" >&2; exit 1 ;;
esac
TARGET="$SSH_USER@$HOST"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

ENVFILE=$(mktemp); trap 'rm -f "$ENVFILE"' EXIT
case "$ROLE" in
  kms) cat > "$ENVFILE" <<EOF
PRF_NAME="$PRF_NAME"
KMS_DATA_DIR="/var/lib/kmssuite/kms"
KMS_TOKEN="$KMS_TOKEN"
KMS_PORT="9001"
KMS_BIND="0.0.0.0"
LOG_LEVEL="INFO"
EOF
  ;;
  prov) cat > "$ENVFILE" <<EOF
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
  client) cat > "$ENVFILE" <<EOF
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
rsync -az --delete -e "ssh ${SSH_OPTS[*]}" \
  --exclude .git --exclude .venv --exclude data --exclude '__pycache__' --exclude '*.egg-info' \
  --exclude 'config/*.env' --exclude '*.kek' --exclude '*.pcap' --exclude 'bench/results' \
  ./ "$TARGET:$REMOTE_DIR/"
scp "${SSH_OPTS[@]}" -q "$ENVFILE" "$TARGET:/tmp/kmssuite-$ROLE.env"

echo "== [$ROLE] aprovisionando el host =="
ssh "${SSH_OPTS[@]}" "$TARGET" "sudo bash '$REMOTE_DIR/deploy/provision_host.sh' '$ROLE' '$REMOTE_DIR' '$SSH_USER'"
echo "== [$ROLE] listo =="
```

```bash
# FILE: deploy/provision_host.sh
#!/usr/bin/env bash
# Se ejecuta EN la máquina remota, con sudo: provision_host.sh ROLE REMOTE_DIR SSH_USER
set -euo pipefail
ROLE=$1; DIR=$2; ME=$3
command -v apt-get >/dev/null || { echo "Solo Debian/Ubuntu/Raspberry Pi OS (apt)" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || { echo "Se requiere Python >= 3.10" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null
apt-get install -y python3-venv python3-pip rsync tcpdump >/dev/null

id kmssuite >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin kmssuite
install -d -m 0750 -o root -g kmssuite /etc/kmssuite

# El archivo .env del cliente lo lee el usuario SSH; los de servidor, solo el usuario kmssuite.
GROUP=kmssuite; [ "$ROLE" = "client" ] && GROUP=$ME
install -m 0640 -o root -g "$GROUP" "/tmp/kmssuite-$ROLE.env" "/etc/kmssuite/$ROLE.env"
rm -f "/tmp/kmssuite-$ROLE.env"
[ "$ROLE" = "client" ] && chgrp "$ME" /etc/kmssuite && chmod 0750 /etc/kmssuite

# Entorno virtual (lo crea el usuario SSH, que es dueño del directorio)
sudo -u "$ME" bash -c "cd '$DIR' && python3 -m venv .venv && .venv/bin/pip install -q -U pip && .venv/bin/pip install -q -e ."

install_unit() {
  sed "s#@REMOTE_DIR@#$DIR#g" "$DIR/deploy/systemd/$1.service" > "/etc/systemd/system/$1.service"
}

case "$ROLE" in
  kms)
    install -d -m 0700 -o kmssuite -g kmssuite /var/lib/kmssuite /var/lib/kmssuite/kms
    install_unit kmssuite-kms
    systemctl daemon-reload
    systemctl enable kmssuite-kms >/dev/null 2>&1
    systemctl restart kmssuite-kms
    sleep 1; systemctl is-active --quiet kmssuite-kms && echo "kmssuite-kms: activo en :9001"
    ;;
  prov)
    install -d -m 0700 -o kmssuite -g kmssuite /var/lib/kmssuite /var/lib/kmssuite/prov
    install_unit kmssuite-prov
    install_unit kmssuite-wpa-ap
    systemctl daemon-reload
    systemctl enable kmssuite-prov kmssuite-wpa-ap >/dev/null 2>&1
    systemctl restart kmssuite-prov kmssuite-wpa-ap
    sleep 1
    systemctl is-active --quiet kmssuite-prov && echo "kmssuite-prov: activo en :9002"
    systemctl is-active --quiet kmssuite-wpa-ap && echo "kmssuite-wpa-ap: activo en :9003"
    ;;
  client)
    echo "cliente listo: usa $DIR/.venv/bin/python y /etc/kmssuite/client.env"
    ;;
  *) echo "rol desconocido: $ROLE" >&2; exit 1 ;;
esac
```

```bash
# FILE: deploy/register_client.sh
#!/usr/bin/env bash
# Uso (desde el portátil): bash deploy/register_client.sh c1
# Registra el cliente en M2 y entrega su KEK a M3 por SSH (canal fuera de banda). La KEK no se guarda en el portátil.
set -euo pipefail
cd "$(dirname "$0")/.."
ID=${1:?uso: register_client.sh ID_CLIENTE}
[[ "$ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]] || { echo "id inválido" >&2; exit 1; }
set -a; . config/hosts.env; set +a
REMOTE_DIR=${REMOTE_DIR:-/opt/kmssuite}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
PROV="$SSH_USER@$PROV_HOST"; CLI="$SSH_USER@$CLIENT_HOST"

ssh "${SSH_OPTS[@]}" "$PROV" "sudo -u kmssuite bash -c 'set -a; . /etc/kmssuite/prov.env; set +a; cd \"$REMOTE_DIR\" && .venv/bin/python -m kmssuite.prov.registry_cli register \"$ID\" --out /var/lib/kmssuite/prov/$ID.kek'"
ssh "${SSH_OPTS[@]}" "$PROV" "sudo cat /var/lib/kmssuite/prov/$ID.kek && sudo shred -u /var/lib/kmssuite/prov/$ID.kek" \
  | ssh "${SSH_OPTS[@]}" "$CLI" "sudo bash -c 'umask 077; cat > /etc/kmssuite/$ID.kek' && sudo chown root:$SSH_USER /etc/kmssuite/$ID.kek && sudo chmod 0640 /etc/kmssuite/$ID.kek"
echo "KEK de '$ID' instalada en $CLIENT_HOST:/etc/kmssuite/$ID.kek y eliminada de $PROV_HOST"
```

## Verificación (sin tocar las máquinas)
```bash
chmod +x deploy/*.sh
bash -n deploy/deploy.sh && bash -n deploy/provision_host.sh && bash -n deploy/register_client.sh && echo sintaxis-ok
command -v shellcheck >/dev/null && shellcheck -S warning deploy/*.sh || echo "(shellcheck no instalado: opcional)"
grep -c "@REMOTE_DIR@" deploy/systemd/*.service     # cada unidad: 2 coincidencias (kms/prov/wpa-ap)
```
Sin `config/hosts.env` el script debe fallar con `Falta config/hosts.env`: `bash deploy/deploy.sh kms; echo $?` → mensaje y código 1.

## Verificación con las máquinas reales
Tras `make deploy-kms deploy-prov deploy-client`, en M1: `systemctl status kmssuite-kms --no-pager | head -5` ⇒ `active (running)`. En M2: lo mismo para `kmssuite-prov` y `kmssuite-wpa-ap`. Si el agente no tiene acceso SSH, esta parte la ejecuta el usuario y pega la salida.

## Endurecimiento opcional (documentar, no automatizar)
Cortafuegos con `ufw`: en M1 permitir 9001 solo desde la IP de M3; en M2 permitir 9002 y 9003 solo desde M3. El transporte no va cifrado a propósito (ver ARCHITECTURE.md): no expongas estos puertos a Internet.

## Al terminar
Marca F14 `[x]` y commit `F14: despliegue en 3 maquinas`.
