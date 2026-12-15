# Instalación, instanciación y pruebas

Operativa del proyecto: cómo instalar el entorno, arrancar los servicios (local o en
una LAN de 3 máquinas) y verificar que todo funciona. El diseño y las decisiones están
en [ARQUITECTURA.md](ARQUITECTURA.md); el resumen rápido vive en el
[README](../README.md).

> **No es un KMS de producción.** TCP sin TLS: no expongas los puertos fuera de una
> LAN/VPN controlada ni uses secretos reales.

## 1. Requisitos

| Requisito | Dónde se usa | Evidencia |
|---|---|---|
| Python ≥ 3.10 | Todo (runtime) | [`pyproject.toml`](../pyproject.toml:8) |
| `cryptography` ≥ 42 | Primitivas AES-GCM / key wrap | [`requirements.txt`](../requirements.txt) |
| `pytest` ≥ 8 (extra `dev`) | Suite de pruebas | [`pyproject.toml`](../pyproject.toml:12) |
| Bash | `make demo-local`, `scripts/`, `deploy/` | [`Makefile`](../Makefile:17) |
| `make` | Atajos de desarrollo | [`Makefile`](../Makefile) |
| SSH + `rsync` + `scp` | Despliegue automatizado | [`deploy/deploy.sh`](../deploy/deploy.sh:93) |
| `apt` + `systemd` | Solo despliegue automatizado (Debian/Ubuntu/Raspberry Pi OS) | [`deploy/provision_host.sh`](../deploy/provision_host.sh:10) |
| `tcpdump` (opcional) | Captura de laboratorio (solo si el sistema lo permite) | pasos en §5 |

## 2. Instalación

```bash
# 1. Entorno virtual e instalación editable con extras de desarrollo
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/python -m pip install -e ".[dev]"   # Windows: .venv\Scripts\python.exe

# 2. Verificación rápida
.venv/bin/python -m pytest
```

### Configuración

No hay ficheros de configuración: todo se lee de variables de entorno
([`common/config.py`](../src/kmssuite/common/config.py:7)). Para los scripts de
despliegue, copia las plantillas y rellénalas:

```bash
cp config/hosts.example.env config/hosts.env
cp config/secrets.example.env config/secrets.env
```

| Variable | Obligatoria | Descripción |
|---|---|---|
| `KMS_TOKEN` | sí (servidor y cliente KMS) | Token compartido; se compara en tiempo constante |
| `KMS_DATA_DIR` | sí (servidor) | Almacén cifrado del Mini-KMS |
| `PROV_DATA_DIR` | sí (servidor provisión) | Datos del registro de KEK |
| `WPA_PASSPHRASE` | sí (AP) | 8–63 caracteres |
| `KMS_HOST` / `PROV_HOST` / `WPA_HOST` | clientes | Destino de cada servicio |
| `*_PORT` / `*_BIND` | no | 9001/9002/9003 por defecto; bind `0.0.0.0` en servidores |
| `REGISTRY_BACKEND` | no | `file` (por defecto) o `envelope` (registro cifrado) |
| `PRF_NAME` | no | `hmac-sha256` (por defecto); alternativas en [`prf.py`](../src/kmssuite/common/prf.py:35) |
| `WPA_SSID` / `WPA_PRF` / `WPA_AP_MAC` / `WPA_STA_MAC` | no | `KmsLab` / `hmac-sha1` / MACs simuladas |
| `LOG_LEVEL` | no | `INFO` por defecto |

## 3. Instanciación en local (una máquina)

Cada servicio es un proceso independiente; consolas separadas y `Ctrl+C` para parar.

| Paso | Comando (raíz del repo) |
|---|---|
| 1. Mini-KMS | `KMS_DATA_DIR=/tmp/kms KMS_TOKEN=tok .venv/bin/python -m kmssuite.kms.server` (:9001) |
| 2. Provisión | `PROV_DATA_DIR=/tmp/prov REGISTRY_BACKEND=envelope .venv/bin/python -m kmssuite.prov.server` (:9002) |
| 3. AP WPA2 | `WPA_PASSPHRASE="frase larga de 8 a 63" WPA_SSID=KmsLab .venv/bin/python -m kmssuite.wpa.ap` (:9003) |
| 4. Registrar cliente | `PROV_DATA_DIR=/tmp/prov .venv/bin/python -m kmssuite.prov.registry_cli register c1 --out c1.kek` (KEK 0600) |
| 5. Cliente KMS | `KMS_TOKEN=tok .venv/bin/python -m kmssuite.kms.cli put mi-dato archivo.bin` |
| 6. Cliente provisión | `.venv/bin/python -m kmssuite.prov.client --host 127.0.0.1 --client-id c1 --kek-file c1.kek --msg hola` |
| 7. Suplicante | `WPA_PASSPHRASE="frase larga de 8 a 63" .venv/bin/python -m kmssuite.wpa.supplicant --host 127.0.0.1` |

Atajo: `make demo-local` arranca todo esto en loopback (puertos 19001–19003 y proxy
19102) con datos temporales y se limpia solo ([`scripts/demo_local.sh`](../scripts/demo_local.sh:34)).

## 4. Instanciación en LAN (3 máquinas)

| Máquina | Rol | Procesos | Puerto TCP |
|---|---|---|---|
| M1 (`kms-vm`) | Mini-KMS | `kmssuite.kms.server` | 9001 |
| M2 (`prov-vm`) | Provisión + AP simulado | `kmssuite.prov.server`, `kmssuite.wpa.ap` | 9002, 9003 |
| M3 (`client-vm`) | Cliente y controlador | CLIs, proxy y benchmark | conexiones a M1/M2 |

1. **Red**: IPs estáticas o VPN con las 3 máquinas comunicadas; comprueba
   `ping -c 3 IP_M1` desde M3.
2. **Firewall**: permite solo desde M3, en M1 el puerto 9001 y en M2 los 9002 y 9003:
   ```bash
   # En M1
   sudo ufw allow from IP_M3 to any port 9001 proto tcp
   # En M2
   sudo ufw allow from IP_M3 to any port 9002 proto tcp
   sudo ufw allow from IP_M3 to any port 9003 proto tcp
   ```
3. **Mismo checkout** en las 3 máquinas y misma versión de Python; `.venv` local por
   portátil; `pytest` en verde antes de empezar.
4. **Secretos de laboratorio**: genera el token en M3
   (`python3 -c 'import secrets; print(secrets.token_hex(24))'`) y úsgalo en M1;
   elige passphrase de 8–63 caracteres y SSID.
5. **Arranque** con las variables de §3 adaptadas: `KMS_BIND=0.0.0.0` en M1,
   `PROV_BIND`/`WPA_BIND=0.0.0.0` en M2; registra el cliente en M2 con
   `registry_cli` y transfiere la KEK a M3 por SCP o medio protegido (`chmod 600`).

## 5. Pruebas

Orden recomendado, de menor a mayor alcance.

| Nivel | Comando | Qué verifica |
|---|---|---|
| Unitaria + integración | `make test` | 11 archivos de [`tests/`](../tests/): primitivas, servicios, flujo completo de los 3 servicios ([`test_integration.py`](../tests/test_integration.py:32)) |
| Demo local integral | `make demo-local` | Cifrado en disco, rotación KEK, sesión de provisión, rechazo de clave alterada por proxy, handshake correcto/equivocado ([`scripts/demo_local.sh`](../scripts/demo_local.sh:59)) |
| Humo sobre despliegue | `make smoke` | Roundtrips reales contra M1/M2 desde M3; requiere `/etc/kmssuite/client.env` y `<ID>.kek` ([`deploy/smoke_test.sh`](../deploy/smoke_test.sh:7)) |

### Pruebas manuales por componente

```bash
# Mini-KMS: cifrar, rotar y recuperar (debe devolver el original)
KMS_HOST=IP_M1 KMS_TOKEN=tok .venv/bin/python -m kmssuite.kms.cli put prueba /tmp/in.txt
KMS_HOST=IP_M1 KMS_TOKEN=tok .venv/bin/python -m kmssuite.kms.cli rotate
KMS_HOST=IP_M1 KMS_TOKEN=tok .venv/bin/python -m kmssuite.kms.cli get prueba /tmp/out.txt
cmp /tmp/in.txt /tmp/out.txt

# Provisión: sesión normal (debe responder ECO: hola)
.venv/bin/python -m kmssuite.prov.client --host IP_M2 --port 9002 \
  --client-id c1 --kek-file c1.kek --msg hola

# Handshake: correcto (HANDSHAKE OK) y equivocado (código de salida 3)
WPA_PASSPHRASE="la-del-laboratorio" .venv/bin/python -m kmssuite.wpa.supplicant --host IP_M2
WPA_PASSPHRASE="otra-cualquiera" .venv/bin/python -m kmssuite.wpa.supplicant --host IP_M2

# Proxy de alteración: en una consola de M3
.venv/bin/python -m kmssuite.tools.tamper_proxy --listen 19102 --target IP_M2:9002 --mode flip
# en otra: el cliente debe responder RECHAZADA y salir con código 3
.venv/bin/python -m kmssuite.prov.client --host 127.0.0.1 --port 19102 \
  --client-id c1 --kek-file c1.kek --msg hola
```

### Verificar que la clave no viaja en claro (opcional)

```bash
sudo tcpdump -i any -U -w /tmp/kmssuite-prov.pcap "tcp port 9002"   # captura mientras corre
.venv/bin/python -m kmssuite.prov.client --host IP_M2 --client-id c1 \
  --kek-file c1.kek --msg hola --debug-print-key                     # imprime SESSION_KEY_HEX
sudo chown "$USER":"$(id -gn)" /tmp/kmssuite-prov.pcap && chmod 600 /tmp/kmssuite-prov.pcap
.venv/bin/python -m kmssuite.tools.pcap_scan /tmp/kmssuite-prov.pcap SESSION_KEY_HEX
```

Resultado esperado: `OK: la clave de sesión no aparece en la captura` (código 0;
código 1 = fuga, [`pcap_scan.py`](../src/kmssuite/tools/pcap_scan.py:33)).

## 6. Despliegue automatizado (opcional)

Solo Debian/Ubuntu/Raspberry Pi OS con `apt` y `systemd`; los 3 hosts con SSH sin
contraseña para `SSH_USER`, `rsync` y Python ≥ 3.10.

```bash
make deploy-kms      # provisiona M1 y deja kmssuite-kms activo en :9001
make deploy-prov     # provisiona M2: provisión :9002 + AP :9003
make deploy-client   # deja M3 con el entorno de cliente y /etc/kmssuite/client.env
make deploy-all      # los tres roles
```

Requisitos previos: `config/hosts.env` y `config/secrets.env` rellenados
([`deploy/deploy.sh`](../deploy/deploy.sh:6)) y las unidades
[`deploy/systemd/`](../deploy/systemd/) (`kmssuite-kms`, `kmssuite-prov`,
`kmssuite-wpa-ap`) con endurecimiento (`ProtectSystem=strict`, usuario dedicado
`kmssuite`, [`kmssuite-kms.service`](../deploy/systemd/kmssuite-kms.service:14)).
Para entregar la KEK del cliente a M3: `bash deploy/register_client.sh c1`.
Verificación posterior: `make smoke`.

## 7. Benchmark de PRF (opcional)

```bash
make bench    # mide PRFs y primitivas → CSV en bench/results/<hostname>.csv
make report   # agrega los CSV → docs/BENCH_REPORT.md y config/selected_prf.env
```

Votan solo `kms_kcv` y `prov_session`; candidatas `hmac-sha256` y `hkdf-sha256`
(`wpa_ptk` no vota por fijar `hmac-sha1`, [`report.py`](../src/kmssuite/bench/report.py:9)).
Para varias máquinas: `make deploy-bench` (ejecuta en M1/M2/M3 vía SSH y agrega) o
ejecuta `run_bench` manualmente en cada una con hostnames distintos y copia los CSV a
`bench/results/` ([`run_bench.py`](../src/kmssuite/bench/run_bench.py:62)).