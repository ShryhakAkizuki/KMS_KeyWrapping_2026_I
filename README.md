# kmssuite — laboratorio de gestión y distribución de claves

Proyecto educativo de criptografía que conecta tres componentes: **Mini-KMS**,
**Provisión de claves** y un **handshake de cuatro mensajes tipo WPA2**. Incluye
pruebas automatizadas, una demo local, benchmark de PRF y scripts opcionales de
despliegue en tres máquinas Linux.

## Flujo del proyecto

1. **Primitivas comunes** (`kmssuite.common`): HMAC_DRBG genera material aleatorio;
   AES-GCM cifra y autentica datos; AES Key Wrap (RFC 3394) envuelve claves; las PRF
   derivan claves; el framing intercambia mensajes JSON sobre TCP.
2. **Mini-KMS** (`kmssuite.kms`): cada objeto se cifra con una DEK distinta. La DEK se
   envuelve con la KEK maestra activa. Al rotar, se vuelven a envolver las DEK y los
   archivos de datos no se recifran.
3. **Provisión** (`kmssuite.prov`): un cliente registrado tiene una KEK. El servidor
   deriva una clave de sesión nueva, la envuelve con esa KEK y la envía; el cliente
   verifica el ICV y ambos protegen sus mensajes con AES-GCM y contadores/AAD. El
   registro se puede guardar en archivo o cifrado en reposo mediante el núcleo local
   de Mini-KMS.
4. **Handshake tipo WPA2** (`kmssuite.wpa`): AP y cliente calculan la PMK desde la
   passphrase y SSID, intercambian nonces, derivan PTK, verifican MIC y entregan la
   GTK envuelta. Es una simulación educativa sobre TCP, no una implementación Wi-Fi.
5. **Benchmark** (`kmssuite.bench`): compara `hmac-sha1`, `hmac-sha256` y
   `hkdf-sha256` para Mini-KMS, Provisión y PTK. Solo votan los escenarios Mini-KMS y
   Provisión; WPA conserva `hmac-sha1` para seguir el flujo de 802.11i del proyecto.

## Instalar y probar en una máquina

Requiere Python 3.10 o posterior.

```bash
python -m venv .venv
# Linux/macOS:
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest
```

En Windows, después de instalar el entorno, ejecuta `python -m pytest` (o
`.venv\Scripts\python.exe -m pytest`).

La demo integral está diseñada para Bash en Linux/WSL y usa puertos loopback
19001–19003 y 19102:

```bash
make demo-local
```

La demo crea datos temporales, comprueba el cifrado/rotación del Mini-KMS, una sesión
de provisión, el rechazo de una clave alterada y un handshake con passphrase correcta
y equivocada. Al terminar elimina los datos y procesos que creó.

## Benchmark

```bash
python -m kmssuite.bench.run_bench --out bench/results --iters 3000 --rounds 2
python -m kmssuite.bench.report
```

El informe queda en `docs/BENCH_REPORT.md` y la selección en
`config/selected_prf.env`. Para F15, `bash deploy/run_bench_all.sh` recoge resultados
de M1, M2 y M3 y vuelve a generar ambos archivos.

## Despliegue con contenedores (opcional, local)

MOD-3 añade un flujo **headless** con tres despliegues Docker **independientes**
(un compose por rol, como la guía LAN): M1 Mini-KMS, M2 Provisión+AP y M3
cliente. Contenedores mínimos con usuario no root, healthcheck, datos
persistentes en volúmenes named e intercomunicación por las IPs Tailscale del
host:

```bash
export KMS_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export WPA_PASSPHRASE="una-frase-larga-segura"   # 8-63 caracteres
# M1:
docker compose -f deploy/docker/docker-compose.kms.yml up -d --wait
# M2:
docker compose -f deploy/docker/docker-compose.prov.yml up -d --wait
# M3 (cliente efímero):
docker compose -f deploy/docker/docker-compose.client.yml run --rm cliente kmssuite.kms.cli status
```

Documentación completa (roles M1/M2/M3, puertos 9001/9002/9003/9102, volúmenes,
Tailscale, build multi-arquitectura y solución de problemas) en
[deploy/README.md](deploy/README.md).

## Interfaz gráfica web (opcional, MOD-4b)

MOD-4b sustituye la GUI Tkinter de MOD-4 por una **GUI web** (FastAPI + Jinja2 +
HTMX) desacoplada de la lógica: consume la misma API interna que la CLI
(`kmssuite.core.service.AppServices`), sin duplicar reglas de negocio. A
diferencia de Tkinter, **sí puede contenerizarse** (no necesita X11, solo un
puerto HTTP):

```bash
pip install -e .
python -m kmssuite.gui_web --host 127.0.0.1 --port 8000   # abre http://127.0.0.1:8000
# o con Docker (compose por rol, como los demás):
docker compose -f deploy/docker/docker-compose.gui.yml up -d --wait
```

- Secciones **Mini-KMS** (put/get/rotate/list), **Provisión** (register/list) y
  **WPA2** (handshake local y prueba de passphrase equivocada).
- Validación de entradas reutilizando `_ID_RE` y `CLIENT_ID_RE` del núcleo y la
  regla de passphrase 8–63 de `deploy/deploy.sh`.
- HTMX hace las interacciones sin JS personalizado; los errores se mapean a
  fragmentos con acción sugerida en español.
- Suite de pruebas de la GUI web y la fachada en [tests/test_gui_web.py](tests/test_gui_web.py).
- Detalles de despliegue (compose, config, secretos) en
  [deploy/README.md](deploy/README.md#headless-por-defecto-vs-con-visualización-mod-4b).

## Despliegue opcional en tres máquinas

- **M1 (`kms`)**: Mini-KMS, TCP 9001.
- **M2 (`prov`)**: Provisión, TCP 9002, y AP de laboratorio, TCP 9003.
- **M3 (`client`)**: clientes, proxy de prueba, captura y benchmark.

Usa Debian/Ubuntu/Raspberry Pi OS, Python 3.10+, SSH con clave y `sudo` sin contraseña.
Desde Bash/WSL, copia `config/hosts.example.env` y `config/secrets.example.env` a
`hosts.env` y `secrets.env`, y reemplaza todos los valores de ejemplo por los reales.
No compartas ni versionees los archivos de secretos.

Para una demo en tres equipos Linux, conectados por switch con IP estática o
por VPN, consulta la [guía de pruebas LAN](docs/GUIA_PRUEBAS_LAN.md). Incluye
un modo manual portable; los scripts automatizados siguen limitados a hosts
con `apt` y `systemd`.

```bash
make deploy-kms
make deploy-prov
make deploy-client
bash deploy/register_client.sh c1
ssh USUARIO@IP_M3 'cd /opt/kmssuite && bash deploy/smoke_test.sh c1'
```

El despliegue no se ejecuta automáticamente desde las pruebas locales: se requiere
acceso a las tres máquinas. Restringe los puertos con firewall a los equipos que los
necesitan.

## Límites importantes

Este repositorio es una **demo académica, no un KMS de producción**. Los servicios
usan TCP sin TLS por decisión del laboratorio; el token del KMS también viaja dentro
de ese transporte. No expongas los puertos a Internet ni uses claves/secretos reales.
La demo de proxy y captura se limita al tráfico de prueba que genera el propio
proyecto.
