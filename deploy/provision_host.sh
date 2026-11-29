#!/usr/bin/env bash
# Se ejecuta EN la máquina remota, con sudo: provision_host.sh ROLE REMOTE_DIR SSH_USER
set -euo pipefail
ROLE=${1:?falta ROLE}
DIR=${2:?falta REMOTE_DIR}
ME=${3:?falta SSH_USER}
[[ $EUID -eq 0 ]] || { echo "Ejecuta este script con sudo" >&2; exit 1; }
[[ "$DIR" =~ ^/[A-Za-z0-9._/-]+$ && "$DIR" != *"/../"* && "$DIR" != */.. ]] \
  || { echo "REMOTE_DIR debe ser una ruta absoluta simple" >&2; exit 1; }
command -v apt-get >/dev/null || { echo "Solo Debian/Ubuntu/Raspberry Pi OS (apt)" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' \
  || { echo "Se requiere Python >= 3.10" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null
apt-get install -y python3-venv python3-pip rsync tcpdump >/dev/null

id kmssuite >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin kmssuite
install -d -m 0750 -o root -g kmssuite /etc/kmssuite

GROUP=kmssuite
if [[ "$ROLE" == "client" ]]; then GROUP=$ME; fi
install -m 0640 -o root -g "$GROUP" "/tmp/kmssuite-$ROLE.env" "/etc/kmssuite/$ROLE.env"
rm -f "/tmp/kmssuite-$ROLE.env"
if [[ "$ROLE" == "client" ]]; then
  chgrp "$ME" /etc/kmssuite
  chmod 0750 /etc/kmssuite
fi

sudo -u "$ME" bash -c "cd '$DIR' && python3 -m venv .venv && .venv/bin/pip install -q -U pip && .venv/bin/pip install -q -e '.[dev]'"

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
    sleep 1
    systemctl is-active --quiet kmssuite-kms && echo "kmssuite-kms: activo en :9001"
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
  *)
    echo "rol desconocido: $ROLE" >&2
    exit 1
    ;;
esac
