#!/bin/sh
# Entrypoint para servicios con estado en volumen (kms y prov):
# 1) Normaliza el propietario del directorio de datos: los volúmenes nombrados
#    pueden nacer root:root (y con permisos que bloquean incluso a root en
#    Docker Desktop/WSL2), y el servidor corre como usuario no root 'kmssuite'.
# 2) Ejecuta el comando recibido como 'kmssuite' via gosu (sin root permanente).
set -e

DATA_ROOT="$(dirname "${KMS_DATA_DIR:-$PROV_DATA_DIR}")"

mkdir -p "$DATA_ROOT" 2>/dev/null || true
chown -R kmssuite:kmssuite "$DATA_ROOT" 2>/dev/null || true
chmod 0700 "$DATA_ROOT" 2>/dev/null || true

exec gosu kmssuite "$@"