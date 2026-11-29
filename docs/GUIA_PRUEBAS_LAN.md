# Guía de pruebas en una LAN: Lubuntu y dos equipos Windows

Esta guía ejecuta el proyecto sin systemd ni SSH. La automatización de
`deploy/` está diseñada para Debian/Ubuntu en los tres hosts; no aprovisiona
Windows. Los servicios Python sí pueden ejecutarse manualmente en Windows.

## 1. Distribución de funciones

Asigna IPs fijas o reservas DHCP y anota los valores:

| Equipo | Función | Puertos TCP |
|---|---|---|
| Windows 1 (`M1`) | Mini-KMS | 9001 |
| Windows 2 (`M2`) | Provisión y AP de handshake | 9002 y 9003 |
| Lubuntu (`M3`) | Cliente, pruebas, proxy de alteración y benchmark | conexión saliente a los anteriores |

Usa las direcciones IP de la LAN, no `127.0.0.1`, entre equipos. En los
comandos siguientes sustituye `IP_M1`, `IP_M2` e `IP_M3` por las direcciones
reales. Los servicios escuchan en `0.0.0.0` por defecto.

El protocolo de laboratorio no usa TLS: realiza las pruebas solo en una LAN
confiable, no expongas los puertos a Internet y utiliza datos, token y
passphrase desechables.

## 2. Preparar Python y el código en cada equipo

El proyecto requiere Python 3.10 o posterior. Copia/clona el mismo checkout
del proyecto a los tres equipos. Incluye `pyproject.toml`, `src/` y `tests/`;
no copies un entorno `.venv` de un equipo a otro.

### Windows 1 y Windows 2

Instala Python 3.10+ (incluye el launcher `py`) y abre PowerShell en la carpeta
del proyecto:

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
```

### Lubuntu

Comprueba primero la versión. Si falta `venv` o `pip`, instala los paquetes del
sistema:

```bash
python3 --version
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

La versión debe ser 3.10 o posterior. Desde la carpeta del proyecto:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest
```

Repite `python -m pytest` con el intérprete de cada equipo si quieres comprobar
su instalación. El entorno de Windows usa
`.venv\Scripts\python.exe`; el de Lubuntu, `.venv/bin/python`.

## 3. Abrir el firewall de Windows

En Windows 1 y Windows 2, abre PowerShell como administrador. Confirma que la
red está marcada como **Privada** y permite los puertos solo desde la IP de
Lubuntu:

```powershell
$ipM3 = "IP_M3"
# Ejecutar en Windows 1:
New-NetFirewallRule -DisplayName "kmssuite KMS LAN" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9001 -RemoteAddress $ipM3 -Profile Private

# Ejecutar en Windows 2:
New-NetFirewallRule -DisplayName "kmssuite PROV LAN" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9002 -RemoteAddress $ipM3 -Profile Private
New-NetFirewallRule -DisplayName "kmssuite WPA LAN" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9003 -RemoteAddress $ipM3 -Profile Private
```

Si se usa otro firewall, crea reglas equivalentes limitadas al origen M3. No
abras 9102 en los servidores: el proxy se ejecuta en Lubuntu para esta prueba.

## 4. Iniciar Mini-KMS en Windows 1

Genera un token de laboratorio en PowerShell:

```powershell
py -3 -c "import secrets; print(secrets.token_hex(24))"
```

Guarda el resultado para utilizar el mismo valor en M1 y M3. En una terminal
PowerShell de Windows 1, desde la raíz del proyecto:

```powershell
$env:KMS_DATA_DIR = "$env:LOCALAPPDATA\kmssuite\kms"
$env:KMS_TOKEN = "PEGA_AQUI_EL_TOKEN_GENERADO"
$env:KMS_BIND = "0.0.0.0"
$env:KMS_PORT = "9001"
.\.venv\Scripts\python.exe -m kmssuite.kms.server
```

Deja esa terminal abierta. Para detener el servicio, usa `Ctrl+C`.

## 5. Registrar cliente e iniciar servicios en Windows 2

En una terminal PowerShell de Windows 2, registra el cliente `c1`. El registro
queda cifrado en reposo en el directorio local del servicio:

```powershell
$env:PROV_DATA_DIR = "$env:LOCALAPPDATA\kmssuite\prov"
$env:REGISTRY_BACKEND = "envelope"
$env:PRF_NAME = "hmac-sha256"
.\.venv\Scripts\python.exe -m kmssuite.prov.registry_cli register c1 --out "$env:USERPROFILE\c1.kek"
```

Transfiere `c1.kek` a Lubuntu **por un canal seguro y fuera de banda** (por
ejemplo, un medio extraíble protegido). No la envíes por los servicios de esta
demo ni la subas al repositorio. Después de verificar la copia en Lubuntu,
elimina el archivo temporal de Windows 2.

Inicia Provisión en esa misma terminal, manteniendo las variables anteriores:

```powershell
$env:PROV_PORT = "9002"
$env:PROV_BIND = "0.0.0.0"
.\.venv\Scripts\python.exe -m kmssuite.prov.server
```

En otra terminal PowerShell de Windows 2, configura e inicia el AP. Usa la
misma passphrase y SSID que se configurarán en Lubuntu:

```powershell
$env:WPA_PASSPHRASE = "frase-lab-temporal-123"
$env:WPA_SSID = "KmsLab"
$env:WPA_PORT = "9003"
$env:WPA_BIND = "0.0.0.0"
$env:WPA_PRF = "hmac-sha1"
.\.venv\Scripts\python.exe -m kmssuite.wpa.ap
```

Deja abiertas las dos terminales de servicio. Las variables `$env:` solo
pertenecen a la terminal donde se asignaron.

## 6. Configurar y probar desde Lubuntu (M3)

En Lubuntu, copia la KEK recibida a un archivo local con permisos restringidos:

```bash
mkdir -p "$HOME/kmssuite-keys"
chmod 700 "$HOME/kmssuite-keys"
# Copia c1.kek a $HOME/kmssuite-keys/c1.kek por el canal seguro acordado.
chmod 600 "$HOME/kmssuite-keys/c1.kek"
```

En una terminal de Lubuntu, configura las direcciones y los mismos valores
compartidos:

```bash
export KMS_HOST="IP_M1" KMS_PORT=9001
export KMS_TOKEN="PEGA_AQUI_EL_MISMO_TOKEN"
export PROV_HOST="IP_M2" PROV_PORT=9002
export WPA_HOST="IP_M2" WPA_PORT=9003
export WPA_PASSPHRASE="frase-lab-temporal-123" WPA_SSID="KmsLab"
export WPA_PRF=hmac-sha1
PY=.venv/bin/python
```

### Mini-KMS: cifrar, rotar y recuperar

```bash
printf 'archivo de prueba LAN\n' > /tmp/kmssuite-entrada.txt
$PY -m kmssuite.kms.cli status
$PY -m kmssuite.kms.cli put prueba-lan /tmp/kmssuite-entrada.txt
$PY -m kmssuite.kms.cli list
$PY -m kmssuite.kms.cli rotate
$PY -m kmssuite.kms.cli get prueba-lan /tmp/kmssuite-salida.txt
cmp /tmp/kmssuite-entrada.txt /tmp/kmssuite-salida.txt && echo "KMS OK"
```

Se espera que `cmp` no muestre diferencias y termine con código 0.

### Provisión: sesión normal y clave alterada

```bash
$PY -m kmssuite.prov.client --host "$PROV_HOST" --port "$PROV_PORT" --client-id c1 --kek-file "$HOME/kmssuite-keys/c1.kek" --msg hola
```

Debe mostrar `ECO: hola` y que la clave de sesión fue verificada. Para probar
el rechazo de alteración, abre otra terminal de Lubuntu, activa el mismo entorno
del proyecto y ejecuta:

```bash
.venv/bin/python -m kmssuite.tools.tamper_proxy --listen 19102 --target IP_M2:9002 --mode flip
```

En la primera terminal, conecta el cliente al proxy local:

```bash
$PY -m kmssuite.prov.client --host 127.0.0.1 --port 19102 --client-id c1 --kek-file "$HOME/kmssuite-keys/c1.kek" --msg hola
```

Debe responder `RECHAZADA: ICV inválido...` y salir con código 3. Detén el proxy
con `Ctrl+C`.

### Handshake tipo WPA2 simulado

Con la configuración correcta:

```bash
$PY -m kmssuite.wpa.supplicant --host "$WPA_HOST" --port "$WPA_PORT"
```

Debe indicar `HANDSHAKE OK`. La passphrase incorrecta debe fallar con código 3:

```bash
env WPA_PASSPHRASE="passphrase-incorrecta" $PY -m kmssuite.wpa.supplicant --host "$WPA_HOST" --port "$WPA_PORT"
```

Este handshake es una simulación educativa sobre TCP, no una conexión Wi-Fi
real ni una implementación de autenticación 802.11.

## 7. Prueba de conectividad y diagnóstico

Desde Lubuntu puedes comprobar que cada puerto acepta conexiones:

```bash
python3 -c 'import socket; s=socket.create_connection(("IP_M1",9001),3); print("9001 OK"); s.close()'
python3 -c 'import socket; s=socket.create_connection(("IP_M2",9002),3); print("9002 OK"); s.close()'
python3 -c 'import socket; s=socket.create_connection(("IP_M2",9003),3); print("9003 OK"); s.close()'
```

Si falla una conexión, confirma la IP en ambos equipos, que el proceso siga
activo, que la regla de firewall corresponda al perfil de red activo y que el
origen permitido sea la IP de M3. En Windows, un administrador puede revisar
el puerto en escucha con:

```powershell
Get-NetTCPConnection -State Listen -LocalPort 9001
```

Cambia el puerto a 9002 o 9003 para revisar Windows 2. El `ConnectionRefused`
normalmente significa que el servicio no está iniciado; un timeout suele
indicar IP o firewall incorrectos.

## 8. Benchmark opcional

Ejecuta el benchmark localmente en cada equipo para comparar sus resultados:

```bash
.venv/bin/python -m kmssuite.bench.run_bench --out bench/results --iters 3000 --rounds 2
```

En Windows, usa `.\.venv\Scripts\python.exe` en lugar de `.venv/bin/python`.
Reúne los CSV de los tres equipos en el mismo directorio y, desde uno de ellos,
ejecuta:

```bash
.venv/bin/python -m kmssuite.bench.report --results bench/results
```

El reporte agrega los hosts cuyos CSV estén presentes. El script
`deploy/run_bench_all.sh` automatiza la recolección solo cuando los tres hosts
son compatibles con el despliegue Linux/SSH configurado; no hace esa copia
automáticamente desde Windows.
