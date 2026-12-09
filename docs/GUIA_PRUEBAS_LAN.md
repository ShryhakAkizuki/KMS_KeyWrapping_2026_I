# Demo del proyecto en tres equipos Linux

Guía para presentar la demo en tres portátiles con distintas distribuciones
Linux, conectados por switch con IP estática o mediante una VPN. La aplicación
se ejecuta con Python; la ruta manual de esta guía no necesita `systemd`,
`apt` ni un usuario `deploy`.

El proyecto requiere Python 3.10+ y `cryptography>=42`. No se ha certificado
en todas las distribuciones: antes de la presentación, instala las
dependencias y verifica la suite en cada portátil. Los scripts de
aprovisionamiento de `deploy/` sí son específicos de `apt` y `systemd`.

## 1. Asignar los roles y conectar la red

| Equipo | Rol | Puerto TCP |
|---|---|---|
| M1 (`kms-vm`) | Mini-KMS | 9001 |
| M2 (`prov-vm`) | Provisión y AP simulado | 9002 y 9003 |
| M3 (`client-vm`) | Cliente, pruebas, proxy y controlador del benchmark | Conexiones a M1 y M2 |

El usuario de Linux puede ser distinto en cada portátil. Para la demo manual no
se requiere crear `deploy`.

### Opción A: switch e IPs estáticas

Si el switch no tiene DHCP, configura IPv4 manual en la interfaz de red de
cada equipo (por ejemplo, en la configuración de NetworkManager):

| Equipo | Dirección de ejemplo | Máscara/prefijo |
|---|---|---|
| M1 | `192.168.50.11` | `/24` |
| M2 | `192.168.50.12` | `/24` |
| M3 | `192.168.50.13` | `/24` |

No configures gateway en una red aislada sin router. Si el switch conecta a un
router, usa sus direcciones y gateway. Evita asignar una IP que ya use otro
dispositivo.

### Opción B: VPN (por ejemplo, Hamachi)

Conecta los tres portátiles a la misma red VPN y utiliza las **IPs asignadas
por la VPN**, no las IPs de Wi-Fi o Ethernet. La VPN debe permitir comunicación
entre miembros y el firewall local debe permitir los puertos de la demo.

En cada equipo, identifica la IP correcta y verifica la conectividad:

```bash
ip -4 addr show
ping -c 3 IP_M1
ping -c 3 IP_M2
ping -c 3 IP_M3
```

Reemplaza `IP_M1`, `IP_M2` e `IP_M3` por las IPs de la interfaz compartida. Si
se usará el benchmark, configura nombres de host distintos y compruébalos con
`hostname`; los CSV se nombran con el hostname.

## 2. Instalar Python, SSH y herramientas

Instala los paquetes equivalentes de la distribución. Elige el bloque
correspondiente y ejecútalo en los tres portátiles; Python debe ser 3.10 o
posterior:

**Debian/Ubuntu y derivados**

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip openssh-client openssh-server git make rsync tcpdump
```

**Fedora**

```bash
sudo dnf install -y python3 python3-pip openssh-clients openssh-server git make rsync tcpdump
```

**Arch Linux**

```bash
sudo pacman -Syu --needed python python-pip openssh git make rsync tcpdump
```

**openSUSE**

```bash
sudo zypper refresh
sudo zypper install -y python3 python3-pip openssh git make rsync tcpdump
```

Comprueba en cada equipo:

```bash
python3 --version
```

Si Python es anterior a 3.10, instala una versión compatible desde los
repositorios de la distribución o su método recomendado antes de continuar.
`pip install` puede necesitar herramientas de compilación si la distribución
no ofrece una rueda compatible de `cryptography`.

### Habilitar SSH (necesario para copiar la KEK o controlar equipos remotamente)

En Debian/Ubuntu, el servicio suele llamarse `ssh`:

```bash
sudo systemctl enable --now ssh
sudo systemctl is-active ssh
```

En Fedora, Arch y openSUSE suele llamarse `sshd`:

```bash
sudo systemctl enable --now sshd
sudo systemctl is-active sshd
```

Si la distribución no usa systemd, inicia `sshd` con su gestor de servicios.
SSH no es necesario para ejecutar los tres servicios manualmente, pero sí para
usar `scp` o los scripts de despliegue. En la primera conexión SSH, verifica la
huella del host antes de aceptarla.

## 3. Permitir tráfico en el firewall

Permite únicamente el tráfico desde M3 a los puertos requeridos. Usa la IP de
M3 en la LAN o VPN elegida.

**Con UFW**, ejecuta en M1:

```bash
sudo ufw allow from IP_M3 to any port 9001 proto tcp
```

En M2:

```bash
sudo ufw allow from IP_M3 to any port 9002 proto tcp
sudo ufw allow from IP_M3 to any port 9003 proto tcp
```

Si M3 se conecta por SSH a M1/M2, permite TCP 22 desde M3 en esos equipos. Si
M2 transferirá la KEK por SCP a M3, permite TCP 22 desde M2 en M3:

```bash
# En M1 y M2, si M3 los controla por SSH
sudo ufw allow from IP_M3 to any port 22 proto tcp

# En M3, si la KEK se transfiere desde M2 por SCP
sudo ufw allow from IP_M2 to any port 22 proto tcp
```

Si el firewall es `firewalld`, crea reglas equivalentes restringidas a la IP
origen correspondiente. Consulta las zonas con `sudo firewall-cmd
--get-active-zones`.

## 4. Copiar el mismo proyecto e instalar dependencias

Copia o clona **la misma versión** del repositorio en los tres equipos. No
copies `.venv` de un portátil a otro. En cada uno, desde la raíz del proyecto:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest
```

La suite debe pasar en cada distribución. Esto instala las dependencias Python
del proyecto (`cryptography`) y pytest para las pruebas. Mantén cada entorno
virtual local al portátil.

Genera un token de laboratorio en M3 y guárdalo para usar el mismo valor en M1:

```bash
python3 -c 'import secrets; print(secrets.token_hex(24))'
```

Elige también una passphrase de prueba de 8 a 63 caracteres y un SSID, por
ejemplo `KmsLab`. No uses secretos reales. Si los puertos cruzan una VPN o LAN
no confiable, recuerda que el protocolo de esta demo no añade TLS.

## 5. Iniciar Mini-KMS en M1

Abre una terminal en M1, desde la raíz del repositorio. Sustituye `IP_M1` por
la IP real de M1 y pega el token generado. Mantén esta terminal abierta:

```bash
export KMS_DATA_DIR="$HOME/kmssuite-data/kms"
export KMS_BIND=0.0.0.0
export KMS_PORT=9001
export KMS_TOKEN="TOKEN_DE_LABORATORIO"
export PRF_NAME=hmac-sha256
.venv/bin/python -m kmssuite.kms.server
```

El servicio crea su almacén bajo `~/kmssuite-data/kms`. Para detenerlo, usa
`Ctrl+C`.

## 6. Registrar el cliente e iniciar servicios en M2

En una terminal de M2 configura el registro cifrado y registra `c1`:

```bash
export PROV_DATA_DIR="$HOME/kmssuite-data/prov"
export REGISTRY_BACKEND=envelope
export PRF_NAME=hmac-sha256
umask 077
.venv/bin/python -m kmssuite.prov.registry_cli register c1 --out "$HOME/c1.kek"
```

Transfiere `$HOME/c1.kek` a M3 por SSH/SCP o mediante un medio protegido. No la
envíes por el protocolo de provisión ni la guardes en el repositorio. En M3,
limita los permisos:

```bash
chmod 600 "$HOME/c1.kek"
```

En la misma terminal de M2, inicia Provisión:

```bash
export PROV_BIND=0.0.0.0
export PROV_PORT=9002
.venv/bin/python -m kmssuite.prov.server
```

Abre otra terminal en M2 e inicia el AP con la passphrase y SSID elegidos:

```bash
export WPA_BIND=0.0.0.0
export WPA_PORT=9003
export WPA_PASSPHRASE="PASSPHRASE_DE_LABORATORIO"
export WPA_SSID="KmsLab"
export WPA_PRF=hmac-sha1
.venv/bin/python -m kmssuite.wpa.ap
```

Mantén ambas terminales abiertas. Cada servicio es un proceso independiente;
`Ctrl+C` lo detiene.

## 7. Ejecutar pruebas desde M3

En una terminal de M3, desde la raíz del repositorio, configura las direcciones
y valores coincidentes con M1 y M2:

```bash
export KMS_HOST=IP_M1 KMS_PORT=9001
export KMS_TOKEN="TOKEN_DE_LABORATORIO"
export PROV_HOST=IP_M2 PROV_PORT=9002
export WPA_HOST=IP_M2 WPA_PORT=9003
export WPA_PASSPHRASE="PASSPHRASE_DE_LABORATORIO"
export WPA_SSID="KmsLab"
export WPA_PRF=hmac-sha1
PY=.venv/bin/python
```

### Mini-KMS: cifrar, rotar y recuperar

```bash
printf 'archivo de prueba LAN\n' > /tmp/kmssuite-entrada.txt
$PY -m kmssuite.kms.cli put prueba-lan /tmp/kmssuite-entrada.txt
$PY -m kmssuite.kms.cli rotate
$PY -m kmssuite.kms.cli get prueba-lan /tmp/kmssuite-salida.txt
cmp /tmp/kmssuite-entrada.txt /tmp/kmssuite-salida.txt && echo "KMS OK"
```

### Provisión: sesión normal

```bash
$PY -m kmssuite.prov.client --host "$PROV_HOST" --port "$PROV_PORT" --client-id c1 --kek-file "$HOME/c1.kek" --msg hola
```

Debe mostrar `ECO: hola` y que la clave de sesión fue verificada.

### Handshake correcto e incorrecto

```bash
$PY -m kmssuite.wpa.supplicant --host "$WPA_HOST" --port "$WPA_PORT"
env WPA_PASSPHRASE="incorrecta-para-la-prueba" $PY -m kmssuite.wpa.supplicant --host "$WPA_HOST" --port "$WPA_PORT"
```

El primero debe indicar `HANDSHAKE OK`; el segundo debe fallar con código 3.
Este es un handshake educativo sobre TCP, no una conexión Wi-Fi real.

### Alteración de clave en tránsito

En otra terminal de M3, desde el repositorio, inicia el proxy:

```bash
.venv/bin/python -m kmssuite.tools.tamper_proxy --listen 19102 --target IP_M2:9002 --mode flip
```

En la primera terminal, apunta el cliente al proxy local:

```bash
$PY -m kmssuite.prov.client --host 127.0.0.1 --port 19102 --client-id c1 --kek-file "$HOME/c1.kek" --msg hola
```

Se espera `RECHAZADA: ICV inválido` y código de salida 3. Detén el proxy con
`Ctrl+C`.

### Captura opcional de la provisión

En una terminal de M3 captura el tráfico entre M3 y M2:

```bash
sudo tcpdump -i any -U -w /tmp/kmssuite-prov.pcap "tcp port 9002"
```

Mientras la captura corre, en otra terminal de M3 repite la provisión con la
opción de depuración:

```bash
.venv/bin/python -m kmssuite.prov.client --host IP_M2 --port 9002 --client-id c1 --kek-file "$HOME/c1.kek" --msg hola --debug-print-key
```

Detén `tcpdump` con `Ctrl+C`. Copia el valor `SESSION_KEY_HEX` que imprimió el
cliente y analiza la captura:

```bash
sudo chown "$USER":"$(id -gn)" /tmp/kmssuite-prov.pcap
chmod 600 /tmp/kmssuite-prov.pcap
.venv/bin/python -m kmssuite.tools.pcap_scan /tmp/kmssuite-prov.pcap SESSION_KEY_HEX
```

Reemplaza `SESSION_KEY_HEX` por el valor hexadecimal completo. El resultado
esperado es que la clave de sesión no aparece en claro.

## 8. Benchmark opcional de las tres máquinas

Ejecuta en cada portátil, desde el checkout:

```bash
.venv/bin/python -m kmssuite.bench.run_bench --out bench/results --iters 3000 --rounds 2
```

Los hostnames deben ser distintos para que los CSV no se sobrescriban. Copia
los tres archivos CSV a `bench/results/` en M3 usando SSH/SCP o un medio
protegido. Desde la raíz del repositorio en M3 genera el informe:

```bash
.venv/bin/python -m kmssuite.bench.report --results bench/results
```

El informe queda en `docs/BENCH_REPORT.md` y la selección en
`config/selected_prf.env`. Esto ejecuta el benchmark de forma manual en
cualquier distribución con los requisitos Python instalados.

## Despliegue automatizado opcional

`make deploy-*` y `deploy/provision_host.sh` **no son portables a cualquier
distribución**: el aprovisionamiento requiere `apt-get` y las unidades de
servicio requieren `systemd`. Para usarlo, los tres hosts deben cumplir esos
requisitos, tener SSH, `rsync`, el mismo usuario de despliegue y `sudo` sin
contraseña. Para la presentación entre distribuciones distintas, usa los pasos
manuales de esta guía; no necesitas crear el usuario `deploy` ni conceder
`NOPASSWD: ALL`.
