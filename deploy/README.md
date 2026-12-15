# Despliegue con contenedores (MOD-3)

Tres **despliegues independientes** —uno por rol— que reproducen la estructura
de [`docs/GUIA_PRUEBAS_LAN.md`](../docs/GUIA_PRUEBAS_LAN.md) con Docker:

| Rol | Compose | Contenedores | Puertos |
|---|---|---|---|
| **M1** Mini-KMS | [`docker/docker-compose.kms.yml`](docker/docker-compose.kms.yml) | `kmssuite-kms` | 9001 |
| **M2** Provisión + AP | [`docker/docker-compose.prov.yml`](docker/docker-compose.prov.yml) | `kmssuite-prov`, `kmssuite-wpa-ap` | 9002, 9003 |
| **M3** Cliente | [`docker/docker-compose.client.yml`](docker/docker-compose.client.yml) | `kmssuite-cliente` (efímero) | ninguno |

Cada rol se ejecuta en su propia máquina (o contenedor/dispositivo). La
intercomunicación usa las **IPs de la tailnet de Tailscale**: Tailscale corre en
la máquina host (no dentro de los contenedores), los servicios escuchan en
`0.0.0.0` del contenedor y el host publica cada puerto en su IP Tailscale
(`KMS_BIND_HOST`, `PROV_BIND_HOST`, `WPA_BIND_HOST`) o en `127.0.0.1` si no se
indica. El cliente (M3) se conecta a `KMS_HOST`/`PROV_HOST`/`WPA_HOST` (IP
Tailscale de M1/M2); si los tres roles corren en la misma máquina, el default
`host.docker.internal` funciona sin configuración extra.

> Flujo **headless por defecto**. La GUI desacoplada es MOD-4 y correrá en el
> host conectándose a los puertos publicados (sin X11). Ver el final.

## Requisitos

- Docker 24+ con Compose v2 (`docker compose version`).
- La imagen `kmssuite:0.1.0` (se construye sola con `--build`; ver
  [Build de la imagen](#build-de-la-imagen)).
- Secretos en el shell del host (nunca se versionan):

```bash
# Token del Mini-KMS (mismo valor en M1 y M3)
export KMS_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
# Passphrase del AP WPA2 (misma en M2 y M3; 8-63 caracteres)
export WPA_PASSPHRASE="una-frase-larga-segura"
```

Sin `KMS_TOKEN`/`WPA_PASSPHRASE` los compose **se niegan a arrancar**
(`${KMS_TOKEN:?...}`), a propósito. Hay un [`docker/.env.example`](docker/.env.example)
de referencia (cópialo a `deploy/docker/.env`; está en `.gitignore`).

## M1 — Mini-KMS

```bash
# En la máquina M1 (IP Tailscale = IP_M1):
export KMS_TOKEN=...
export KMS_BIND_HOST=IP_M1          # opcional; si no, 127.0.0.1
docker compose -f deploy/docker/docker-compose.kms.yml up -d --wait
```

Datos persistentes en el volumen named `kms-data` (montado en
`/var/lib/kmssuite/kms`). Configuración montada de solo lectura desde
[`docker/docker-compose.kms.toml`](docker/docker-compose.kms.toml).

## M2 — Provisión + AP WPA2

```bash
# En la máquina M2 (IP Tailscale = IP_M2):
export WPA_PASSPHRASE=...
export PROV_BIND_HOST=IP_M2         # opcional; si no, 127.0.0.1
export WPA_BIND_HOST=IP_M2          # opcional; si no, 127.0.0.1
docker compose -f deploy/docker/docker-compose.prov.yml up -d --wait
```

Registro del cliente `c1` (genera la KEK en el volumen `prov-data`):

```bash
docker compose -f deploy/docker/docker-compose.prov.yml run --rm --entrypoint "" \
  prov python -m kmssuite.prov.registry_cli register c1 --out /var/lib/kmssuite/prov/c1.kek
```

Transfiere `c1.kek` a M3 por un canal seguro (SCP/medio protegido); **no** la
versionees ni la envíes por el protocolo de provisión.

## M3 — Cliente

```bash
# En la máquina M3: copia c1.kek a deploy/docker/c1.kek y exporta:
export KMS_TOKEN=...                # mismo que M1
export KMS_HOST=IP_M1               # Mini-KMS (o host.docker.internal si todo es local)
export PROV_HOST=IP_M2              # Provisión
export WPA_HOST=IP_M2               # AP WPA2
export WPA_PASSPHRASE=...           # misma que M2

# Mini-KMS: cifrar, recuperar y rotar (datos de prueba en el volumen cliente-data):
docker compose -f deploy/docker/docker-compose.client.yml run --rm \
  -v "$(pwd)/prueba-lan.txt:/data/prueba-lan.txt:ro" \
  cliente kmssuite.kms.cli put prueba-lan /data/prueba-lan.txt
docker compose -f deploy/docker/docker-compose.client.yml run --rm \
  cliente kmssuite.kms.cli get prueba-lan /data/salida.txt
docker compose -f deploy/docker/docker-compose.client.yml run --rm \
  cliente kmssuite.kms.cli rotate

# Provisión (usa la KEK montada en /var/lib/kmssuite/kek/c1.kek):
docker compose -f deploy/docker/docker-compose.client.yml run --rm \
  cliente kmssuite.prov.client --host "$PROV_HOST" --port 9002 \
  --client-id c1 --kek-file /var/lib/kmssuite/kek/c1.kek --msg hola

# Handshake WPA2:
docker compose -f deploy/docker/docker-compose.client.yml run --rm \
  cliente kmssuite.wpa.supplicant --host "$WPA_HOST" --port 9003
```

El cliente es **efímero** (`restart: "no"`, sin healthcheck): ejecuta un comando
y termina. No publica puertos; solo se conecta.

## Puertos y volúmenes

| Servicio | Puerto contenedor | Publicado en el host | Volumen de datos |
|---|---|---|---|
| `kmssuite-kms` | 9001 | `IP_M1:9001` (o `127.0.0.1:9001`) | `kms-data` |
| `kmssuite-prov` | 9002 | `IP_M2:9002` (o `127.0.0.1:9002`) | `prov-data` |
| `kmssuite-wpa-ap` | 9003 | `IP_M2:9003` (o `127.0.0.1:9003`) | — |
| `kmssuite-cliente` | — | ninguno | `cliente-data` (trabajo) |

- El puerto **9102** del proxy atacante ([`tools/tamper_proxy.py`](../src/kmssuite/tools/tamper_proxy.py))
  pertenece al cliente (M3) y **no** se publica desde compose: se ejecuta a
  demanda con `run --rm` siguiendo la guía LAN.
- `kms-data`, `prov-data` y `cliente-data` son volúmenes named: los datos
  sobreviven a `down` y solo se pierden con `down -v`.
- La configuración no sensible se monta de solo lectura
  (`docker/docker-compose.<rol>.toml` → `/etc/kmssuite/kmssuite.toml`). Los
  secretos llegan solo por `environment`. La imagen no contiene secretos
  (`docker history` verificado).

## Parada y limpieza

```bash
# En cada máquina, con su compose:
docker compose -f deploy/docker/docker-compose.kms.yml down        # conserva datos
docker compose -f deploy/docker/docker-compose.kms.yml down -v     # borra datos también
# (idem para .prov.yml y .client.yml)
```

## Build de la imagen

Local (una arquitectura):

```bash
docker build -t kmssuite:0.1.0 .
```

Multi-arquitectura (requiere `docker buildx` y un registry para `--push`; sin
registry usa `--load` para una sola arquitectura):

```bash
docker buildx build --platform linux/amd64,linux/arm64 -t kmssuite:0.1.0 --push .
```

Un solo [`Dockerfile`](../Dockerfile) genérico sirve a los tres roles: el rol se
elige con `command` (`ENTRYPOINT ["python", "-m"]`). Etapa `build` instala el
paquete en `/opt/venv` (`cryptography>=42` publica wheels manylinux
amd64/arm64: sin toolchain); etapa `runtime` copia solo el venv, crea el usuario
de sistema `kmssuite`, define `KMSSUITE_CONFIG` y un `HEALTHCHECK` que abre un
socket al puerto del servicio (sin `curl`).

## Headless (por defecto) vs con visualización (MOD-4)

- **Headless (MOD-3, este directorio):** servicios TCP en contenedores + CLI.
  Se opera con `kmssuite.kms.cli`, `kmssuite.prov.client`,
  `kmssuite.wpa.supplicant` desde el host o el contenedor cliente contra las IPs
  de la tailnet.
- **Con visualización (MOD-4, implementado):** la GUI Tkinter (`python -m
  kmssuite.gui`) corre **en el host** y consume la misma API interna que la CLI
  (`kmssuite.core.service.AppServices`), conectándose a los puertos publicados
  en `127.0.0.1` (o en la IP Tailscale de M1/M2 vía `KMS_HOST`/`PROV_HOST`/
  `WPA_HOST`). No se necesita X11 ni una imagen `Dockerfile.gui`: la GUI nunca
  corre dentro de los contenedores.

### Empaquetado de la GUI con PyInstaller (4.4)

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name kmssuite-gui src/kmssuite/gui/app.py
```

- **Windows / macOS:** no requieren dependencias extra (Tkinter viene con el
  Python oficial). El binario queda en `dist/kmssuite-gui(.exe)`.
- **Linux:** requiere el soporte Tk del sistema: `sudo apt install python3-tk`
  (Debian/Ubuntu) o el equivalente de tu distribución.
- Ambas arquitecturas (x86_64/ARM64) funcionan: PyInstaller empaqueta el
  intérprete y Tkinter; no hay código nativo propio que compilar.
- **Licencia:** el repo es AGPL-3.0; al distribuir binarios PyInstaller debes
  mantener esa licencia y ofrecer el código fuente (ver MOD-5).

### Cómo usar la GUI con los contenedores (4.5)

1. Levanta los servicios (M1 y/o M2) como en las secciones anteriores.
2. Exporta en el shell del host la configuración de la GUI (misma precedencia
   que la CLI: `defaults < TOML < env`):

```bash
export KMS_HOST=127.0.0.1        # o la IP Tailscale de M1
export KMS_TOKEN=...             # mismo token de M1
export PROV_HOST=127.0.0.1       # o la IP Tailscale de M2
export WPA_HOST=127.0.0.1        # o la IP Tailscale de M2
export WPA_PASSPHRASE=...        # misma passphrase de M2
```

3. Arranca la GUI en el host: `python -m kmssuite.gui`. Usa la pestaña
   **Conexión** para probar el acceso al Mini-KMS antes de operar.

## Solución de problemas

| Síntoma | Causa probable | Solución |
|---|---|---|
| `required variable KMS_TOKEN is missing` | Falta exportar el secreto | Exporta `KMS_TOKEN`/`WPA_PASSPHRASE` antes de `up`/`run` |
| `Connection refused` desde el cliente | `KMS_HOST`/`PROV_HOST` mal (127.0.0.1 no reaches el host publicado) | Usa la IP Tailscale real o `host.docker.internal` |
| Contenedor `unhealthy` tras 60 s | Config inválida (código 4) | `docker logs kmssuite-kms` |
| `Permission denied` al escribir en `/data` | Volumen creado como root | Reconstruye la imagen (`/data` ya trae chmod 0777) o `down -v` |
| El cliente no encuentra `c1.kek` | Falta copiar la KEK | Cópiala a `deploy/docker/c1.kek` (canal seguro) |
| Puerto 9001/9002/9003 en uso | Otro proceso local | Para el proceso o ajusta `*_BIND_HOST`/mapeo |