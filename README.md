# kmssuite

Laboratorio educativo de criptografía aplicada: **gestión de claves (KMS), provisión de
claves a clientes y handshake de cuatro mensajes tipo WPA2**, todo sobre TCP con las
primitivas de la RFC 3394, AES-GCM, HMAC-DRBG y PRFs intercambiables. Orientado a
estudiantes y a quien quieras entender el flujo completo de una clave, desde su
generación hasta su uso en una sesión cifrada.

> **No es un KMS de producción.** Los servicios usan TCP sin TLS por decisión del
> laboratorio. No expongas los puertos a Internet ni uses claves reales.

## Stack

| Componente | Versión |
|---|---|
| Python | ≥ 3.10 ([`pyproject.toml`](pyproject.toml:8)) |
| `cryptography` | ≥ 42 (única dependencia de runtime, [`requirements.txt`](requirements.txt:1)) |
| `pytest` | ≥ 8 (extra `dev`) |
| Despliegue | Bash, SSH, `rsync`, systemd (opcional, [`deploy/`](deploy/)) |

## Ejecutar en local

Requisitos: Python 3.10+ y, para la demo local y los scripts, Bash (Linux/WSL/Git Bash
en Windows).

```bash
# 1. Entorno e instalación
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"    # Windows: .venv\Scripts\python.exe

# 2. Pruebas (11 archivos en tests/)
make test

# 3. Demo integral: arranca Mini-KMS + Provisión + AP WPA2 + proxy de
#    alteración en loopback (puertos 19001-19003 y 19102), verifica cifrado,
#    rotación, sesión de provisión, rechazo de clave alterada y handshake
#    correcto/equivocado, y limpia todo al terminar.
make demo-local
```

## Estructura del repositorio

| Ruta | Contenido |
|---|---|
| [`src/kmssuite/common/`](src/kmssuite/common/) | Primitivas: key wrap, AEAD, DRBG, PRF, framing, servidor TCP, config, fsutil |
| [`src/kmssuite/kms/`](src/kmssuite/kms/) | Mini-KMS: núcleo, servidor, cliente y CLI |
| [`src/kmssuite/prov/`](src/kmssuite/prov/) | Provisión: registro de KEK, servidor, cliente, CLI |
| [`src/kmssuite/wpa/`](src/kmssuite/wpa/) | Handshake tipo WPA2: núcleo, AP y suplicante |
| [`src/kmssuite/tools/`](src/kmssuite/tools/) | Proxy de alteración y escáner de capturas |
| [`src/kmssuite/bench/`](src/kmssuite/bench/) | Benchmark de PRF y generador de informe |
| [`tests/`](tests/) | Suite pytest (unitaria + integración de los 3 servicios) |
| [`scripts/`](scripts/) | `demo_local.sh` |
| [`deploy/`](deploy/) | Despliegue opcional: scripts, unidades systemd, ejemplos |
| [`config/`](config/) | Plantillas de variables: `hosts.example.env`, `secrets.example.env` |
| [`docs/`](docs/) | [Arquitectura](docs/ARQUITECTURA.md) e [instalación/pruebas](docs/INSTALACION_Y_PRUEBAS.md) |
| [`bench/results/`](bench/results/) | CSV del benchmark (generado, ignorado por git) |

## Arquitectura

Tres paquetes de servicio (`kms`, `prov`, `wpa`) sobre una capa común; cada servicio es
un proceso con `python -m` que reutiliza el servidor TCP de
[`common/server.py`](src/kmssuite/common/server.py:29).

```mermaid
flowchart LR
    CLI["CLI / clientes<br/>(M3)"] --> KMS["kms.server :9001"]
    CLI --> PROV["prov.server :9002"]
    CLI --> AP["wpa.ap :9003"]
    COM["common<br/>keywrap · aead · drbg · prf · framing · server"]
    COM -.-> KMS & PROV & AP
```

| Servicio | Puerto | Entrada | Estado |
|---|---|---|---|
| `kmssuite.kms.server` | 9001 | Token + JSON por trama | Almacén cifrado en `KMS_DATA_DIR` |
| `kmssuite.prov.server` | 9002 | `hello` con `client_id` | Registro de KEK (`file` o `envelope`) en `PROV_DATA_DIR` |
| `kmssuite.wpa.ap` | 9003 | Handshake de 4 mensajes | En memoria (PMK por entorno) |

Decisiones estructurales, modelo de datos y diagramas de secuencia completos:
[docs/ARQUITECTURA.md](docs/ARQUITECTURA.md).

## Flujo principal: sesión de provisión

1. El cliente se registra una vez con `python -m kmssuite.prov.registry_cli register c1 --out c1.kek` (KEK escrita con permisos 0600).
2. Cliente → servidor: `{type: "hello", client_id}` ([`prov/server.py`](src/kmssuite/prov/server.py:22)).
3. El servidor genera `sid` y una clave de sesión nueva, la envuelve con la KEK del cliente y la envía (`wrap_key`, RFC 3394).
4. El cliente desenvuelve y verifica el ICV; si falla, responde `reject` y sale con código 3.
5. Ambos intercambian mensajes sellados con AES-GCM cuyo AAD liga `sid + dirección + contador`: reordenar o repetir un mensaje rompe el tag.
6. Al cerrar, la clave de sesión se descarta; cada sesión usa una clave distinta.

## Cómo extender un componente nuevo

El patrón real del repo (ver [`kms/server.py`](src/kmssuite/kms/server.py:16) como plantilla):

```python
def make_handler(estado, ...):          # 1. estado explícito, sin globals
    def handle(sock, addr):
        req = recv_msg(sock)            # 2. tramas de common.framing
        ...                             # 3. primitivas de common
        except IntegrityError:          # 4. siempre rechazar, nunca arreglar
            send_msg(sock, {"ok": False, "error": "integridad"})  # 5. respuesta opaca
    return handle

serve_forever(env("X_BIND", "0.0.0.0"), env_int("X_PORT", 9000), make_handler(...))
```

Reglas: configuración por variables de entorno con [`common/config.py`](src/kmssuite/common/config.py:7);
estado en disco con `atomic_write`; fallos de integridad ⇒ `IntegrityError`; una entrada
nueva de PRF se añade al registro [`PRFS`](src/kmssuite/common/prf.py:35) y se prueba con un
vector conocido (ver [`tests/test_prf.py`](tests/test_prf.py)).

## Comandos esenciales

| Comando | Qué hace |
|---|---|
| `make venv` | Crea `.venv` e instala el proyecto con extras `dev` |
| `make test` | Ejecuta la suite completa |
| `make demo-local` | Demo de los 3 servicios + proxy en loopback (Bash) |
| `make bench` | Ejecuta el benchmark de PRF → CSV en `bench/results/` |
| `make report` | Genera `docs/BENCH_REPORT.md` y `config/selected_prf.env` (artefactos generados, no versionados) |
| `make smoke` | Prueba de humo contra el despliegue en 3 máquinas |
| `make deploy-kms` / `deploy-prov` / `deploy-client` | Despliegue por rol vía SSH (requiere `config/hosts.env` y `config/secrets.env`) |
| `make deploy-all` / `deploy-bench` | Los tres roles / benchmark en las 3 máquinas |

Servicios y CLIs (desde la raíz del repo):

```bash
KMS_DATA_DIR=/tmp/kms KMS_TOKEN=tok python -m kmssuite.kms.server        # M1
PROV_DATA_DIR=/tmp/prov REGISTRY_BACKEND=envelope python -m kmssuite.prov.server  # M2
WPA_PASSPHRASE="frase larga de 8 a 63 caracteres" WPA_SSID=KmsLab python -m kmssuite.wpa.ap  # M2
python -m kmssuite.prov.registry_cli register c1 --out c1.kek            # en M2
KMS_HOST=IP_M1 KMS_TOKEN=tok python -m kmssuite.kms.cli put mi-dato archivo.bin
python -m kmssuite.prov.client --host IP_M2 --client-id c1 --kek-file c1.kek --msg hola
python -m kmssuite.wpa.supplicant --host IP_M2                           # pide WPA_PASSPHRASE
```

Códigos de salida usados por los CLIs: `0` = ok, `2` = error de uso o remoto, `3` =
rechazo por integridad (ICV/MIC inválido).

## Configuración

Copia [`config/secrets.example.env`](config/secrets.example.env:1) y
[`config/hosts.example.env`](config/hosts.example.env:1) a `config/secrets.env` y
`config/hosts.env` (ignorados por git) y rellena los valores. Variables por servicio:

| Prefijo | Variables |
|---|---|
| KMS (servidor) | `KMS_DATA_DIR`*, `KMS_TOKEN`*, `KMS_PORT` (9001), `KMS_BIND` (0.0.0.0), `PRF_NAME` (hmac-sha256) |
| KMS (cliente) | `KMS_HOST` (127.0.0.1), `KMS_PORT`, `KMS_TOKEN`* |
| Prov | `PROV_DATA_DIR`*, `REGISTRY_BACKEND` (file\|envelope), `PROV_PORT` (9002), `PROV_BIND` |
| WPA | `WPA_PASSPHRASE`*, `WPA_SSID` (KmsLab), `WPA_PORT` (9003), `WPA_BIND`, `WPA_PRF` (hmac-sha1), `WPA_AP_MAC`, `WPA_STA_MAC` |
| Global | `LOG_LEVEL` (INFO) |

\* Obligatorias. Detalle completo en las cabeceras de los módulos de servicio.

## Documentación

| Documento | Contenido |
|---|---|
| [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md) | Decisiones y trade-offs, modelo de datos, flujos críticos (Mermaid), puntos de extensión |
| [docs/INSTALACION_Y_PRUEBAS.md](docs/INSTALACION_Y_PRUEBAS.md) | Instalación, instanciación local y en LAN (3 máquinas), pruebas, despliegue y benchmark |

Archivos clave del código: [`kms/core.py`](src/kmssuite/kms/core.py:23) (lógica del KMS),
[`prov/server.py`](src/kmssuite/prov/server.py:19) y [`prov/client.py`](src/kmssuite/prov/client.py:19)
(sesión de provisión), [`wpa/handshake.py`](src/kmssuite/wpa/handshake.py:64) (núcleo del
handshake).
