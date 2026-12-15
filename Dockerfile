# MOD-3/3.1: imagen reproducible, multi-etapa, usuario no root y sin secretos en build.
# Imagen GENÉRICA: un solo Dockerfile sirve a los tres roles (M1=kms, M2=prov+wpa-ap,
# M3=cliente). El rol se elige con `command` (ENTRYPOINT python -m), igual que en la
# guía LAN (docs/GUIA_PRUEBAS_LAN.md), donde cada rol es un proceso independiente.
# La configuración (KMSSUITE_CONFIG=/etc/kmssuite/kmssuite.toml) y los datos llegan
# por volumen; la intercomunicación usa las IPs Tailscale del HOST (Tailscale corre
# en la máquina, no dentro de los contenedores).
# Build local (una arquitectura):  docker build -t kmssuite:0.1.0 .
# Build multi-arquitectura:        docker buildx build --platform linux/amd64,linux/arm64 -t kmssuite:0.1.0 --push .

# ---- Etapa de build: se instala el paquete en un venv aislado -----------------
FROM python:3.12-slim-bookworm AS build

# cryptography publica wheels manylinux amd64/arm64 desde v42+: no se necesita toolchain.
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install .

# ---- Etapa runtime: mínima, usuario no root, sin secretos embebidos ----------
FROM python:3.12-slim-bookworm AS runtime

# Script de healthcheck: abre un socket al puerto del servicio (evita instalar curl).
# Lee KMSSUITE_HEALTH_PORT (lo fija compose por servicio); default 9001 (Mini-KMS).
COPY --from=build /opt/venv /opt/venv
RUN printf '%s\n' \
    '#!/opt/venv/bin/python' \
    '"""Healthcheck: abre un socket TCP al puerto dado (default 9001)."""' \
    'import os' \
    'import socket' \
    'port = int(os.environ.get("KMSSUITE_HEALTH_PORT", "9001"))' \
    'try:' \
    '    with socket.create_connection(("127.0.0.1", port), timeout=2):' \
    '        raise SystemExit(0)' \
    'except OSError:' \
    '    raise SystemExit(1)' \
    > /usr/local/bin/kmssuite-healthcheck \
    && chmod 0755 /usr/local/bin/kmssuite-healthcheck

# Usuario y grupo sin privilegios; directorios de config y datos para volúmenes.
# /data es el directorio de trabajo del cliente (M3): los volúmenes named se
# crean con root, así que se fija la propiedad y el modo 0777 (laboratorio).
RUN groupadd --system kmssuite \
    && useradd --system --gid kmssuite --create-home --shell /usr/sbin/nologin kmssuite \
    && mkdir -p /etc/kmssuite /var/lib/kmssuite/kms /var/lib/kmssuite/prov /data \
    && chown -R kmssuite:kmssuite /etc/kmssuite /var/lib/kmssuite \
    && chmod 0777 /data

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    KMSSUITE_CONFIG=/etc/kmssuite/kmssuite.toml

WORKDIR /home/kmssuite
USER kmssuite

# 9001 Mini-KMS · 9002 Provisión · 9003 AP WPA2.
# En los despliegues independientes cada rol publica el puerto que le corresponde
# (el cliente M3 no publica ninguno: solo conecta a los servicios).
EXPOSE 9001 9002 9003

# El healthcheck lee KMSSUITE_HEALTH_PORT (lo fija compose por servicio); default 9001.
# Solo aplica a los servicios que abren un puerto (kms/prov/wpa-ap); el cliente no lo usa.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["kmssuite-healthcheck"]

# Imagen genérica: el rol se elige con `command` (ENTRYPOINT python -m).
# Por defecto arranca el Mini-KMS; cada despliegue independiente pasa su módulo:
#   command: python -m kmssuite.kms.server | kmssuite.prov.server | kmssuite.wpa.ap
# El cliente (M3) usa módulos de CLI: kmssuite.kms.cli, kmssuite.prov.client, etc.
ENTRYPOINT ["python", "-m"]
CMD ["kmssuite.kms.server"]