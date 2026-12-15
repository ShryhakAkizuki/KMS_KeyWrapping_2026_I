# Arquitectura de kmssuite

Decisiones estructurales del repositorio: límites entre módulos, modelo de datos,
flujos críticos y puntos de extensión. Cómo instalar y probar vive en
[INSTALACION_Y_PRUEBAS.md](INSTALACION_Y_PRUEBAS.md); el resumen rápido, en el
[README](../README.md).

## 1. Principios

| Principio | Evidencia |
|---|---|
| Dependencia en una sola dirección: `common` no conoce `kms`/`prov`/`wpa` | [`common/server.py`](../src/kmssuite/common/server.py:11) recibe la lógica del servicio como parámetro (`handle`) |
| Primitivas puras; el estado persistente vive solo en disco | [`aead.py`](../src/kmssuite/common/aead.py:14), [`keywrap.py`](../src/kmssuite/common/keywrap.py:14) |
| Un único tipo de excepción de integridad | [`IntegrityError`](../src/kmssuite/common/keywrap.py:10) lo reusan `aead`, `keywrap` y [`wpa/handshake.py`](../src/kmssuite/wpa/handshake.py:117) |
| Las respuestas de red no filtran detalles internos | El servicio KMS responde `"integridad"` genérico ([`kms/server.py`](../src/kmssuite/kms/server.py:42)); lo fija `tests/test_kms_service.py` |
| Configuración 100 % por variables de entorno | [`common/config.py`](../src/kmssuite/common/config.py:7); no hay ficheros de configuración salvo los `*.env` de [`config/`](../config/) |
| Persistencia atómica con permisos restringidos | [`fsutil.atomic_write`](../src/kmssuite/common/fsutil.py:9) para KEKs, objetos y registro; `0o600`/`0o700` en [`kms/core.py`](../src/kmssuite/kms/core.py:29) |

## 2. Diagrama de arquitectura

```mermaid
flowchart LR
    subgraph M1[M1 · rol kms]
        KMS["kmssuite.kms.server :9001"]
        KS[("almacén cifrado<br/>state.json + keks/ + objects/")]
        KMS --- KS
    end
    subgraph M2[M2 · rol prov]
        PROV["kmssuite.prov.server :9002"]
        AP["kmssuite.wpa.ap :9003"]
        REG[("registro de KEK<br/>file o envelope")]
        PROV --- REG
    end
    subgraph M3[M3 · rol client]
        CLI["CLI: kms.cli · prov.client · wpa.supplicant"]
        TPX["tamper_proxy :9102"]
        BENCH["bench.run_bench / report"]
    end
    COM["kmssuite.common<br/>keywrap · aead · drbg · prf · framing · server · fsutil"]
    CLI --> KMS
    CLI --> PROV
    CLI --> AP
    CLI -.-> TPX -.-> PROV
    COM -. "lo usan todos" .-> KMS & PROV & AP
```

Cada servicio es un proceso independiente arrancado con `python -m …` que reutiliza el
mecanismo TCP de [`common/server.py`](../src/kmssuite/common/server.py:29): un hilo por
conexión, timeout de 30 s y manejo centralizado de errores. Los roles M1/M2/M3 son los
que usan los scripts de [`deploy/`](../deploy/) y la guía
[INSTALACION_Y_PRUEBAS.md](INSTALACION_Y_PRUEBAS.md).

## 3. Límites entre módulos

| Módulo | Conoce a | No conoce a |
|---|---|---|
| `common` | Solo la librería estándar y `cryptography` | `kms`, `prov`, `wpa` |
| `kms` | `common` | `prov`, `wpa` |
| `prov` | `common` y `kms.core.MiniKms` (solo para el backend `envelope` del registro, [`registry.py`](../src/kmssuite/prov/registry.py:11)) | `kms.server`, `wpa` |
| `wpa` | `common` | `kms`, `prov` |
| `tools`, `bench` | `common` y `wpa.handshake` (etiquetas del benchmark) | Los servidores |

La única dependencia entre servicios es `prov → kms` y es deliberada: el registro
cifrado en reposo reutiliza el Mini-KMS local como caja fuerte
([`registry.py`](../src/kmssuite/prov/registry.py:27)).

## 4. Modelo de datos

### 4.1 Almacén Mini-KMS (`KMS_DATA_DIR`)

```text
KMS_DATA_DIR/                    (0o700)
├── state.json                   # {"active_version", "prf", "kcv": {v: hex}}
├── keks/v{n}.key                # KEK de 32 bytes, 0o600
└── objects/
    ├── {id}.bin                 # nonce ‖ AES-GCM(DEK, data, aad=id) ‖ tag
    └── {id}.dek.json            # {"kek_version": n, "wrapped_dek": b64}
```

Definido en [`kms/core.py`](../src/kmssuite/kms/core.py:23). El `id` se valida contra
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` para evitar traversal de rutas
([`core.py`](../src/kmssuite/kms/core.py:16)).

### 4.2 Trama de red (todos los servicios)

`4 bytes longitud (big-endian) + JSON UTF-8`; los binarios viajan en base64; límite
duro de 64 MiB ([`framing.py`](../src/kmssuite/common/framing.py:9)).

### 4.3 Registro de provisión (`PROV_DATA_DIR`)

Un JSON `{"client_id": {"kek": "<hex>"}}` con dos backends intercambiables
([`registry.py`](../src/kmssuite/prov/registry.py:76)):

- `file`: `registry.json` en claro (0600).
- `envelope`: el JSON se guarda como objeto `prov-registry` cifrado por un Mini-KMS
  local.

### 4.4 WPA

Sin persistencia: la PMK se deriva al arrancar desde `WPA_PASSPHRASE` + `WPA_SSID`
(PBKDF2-HMAC-SHA1, 4096 iteraciones, [`handshake.py`](../src/kmssuite/wpa/handshake.py:33));
PTK y GTK viven solo en memoria del proceso.

## 5. Flujos críticos

### 5.1 Sesión de provisión (flujo principal)

```mermaid
sequenceDiagram
    participant C as Cliente (prov.client)
    participant S as Servidor (prov.server :9002)
    participant R as Registro (file o envelope)
    C->>S: hello {client_id}
    S->>R: get(client_id) → KEK
    Note over S: sid = DRBG(16 B)<br/>seed = DRBG(32 B)<br/>key = derive(prf, seed,<br/>"prov-session", id‖sid, 32)
    S->>C: key {sid, wrapped = wrap_key(KEK, key)}
    Note over C: unwrap_key(KEK, wrapped)<br/>ICV inválido → rechazo
    C->>S: ready
    loop cada mensaje
        C->>S: msg {ct = AES-GCM(key, m, aad = sid‖"C"‖i)}
        S->>C: msg {ct = AES-GCM(key, "ECO: "‖m, aad = sid‖"S"‖i)}
    end
    C->>S: bye
```

Cada sesión usa una clave efímera distinta (lo fija [`tests/test_prov.py`](../tests/test_prov.py)).
El AAD [`session_aad(sid, dirección, contador)`](../src/kmssuite/prov/proto.py:10) liga
cada mensaje a su posición: reordenar, repetir o intercambiar mensajes rompe el tag. Si
la KEK del cliente no corresponde o la clave viaja alterada, el ICV de RFC 3394 falla
y el cliente rechaza con código de salida 3 ([`prov/client.py`](../src/kmssuite/prov/client.py:29)).

### 5.2 Rotación de KEK (Mini-KMS)

```mermaid
flowchart TD
    A["rotate()"] --> B["Crear keks/v{n+1}.key con el DRBG<br/>y registrar su KCV en state.json"]
    B --> C["active_version = n+1 (atomic_write)"]
    C --> D{"¿DEK envuelta con versión antigua?"}
    D -- sí --> E["Desenvolver con la KEK antigua<br/>reenvolver con la nueva<br/>(el .bin NO se recifra)"]
    D -- no --> F["Omitir"]
    E --> G["Borrar keks/v*.key con versión < activa"]
    F --> G
    G --> H["Devolver nº de objetos reenvueltos"]
```

Consecuencia verificada por [`tests/test_kms_core.py`](../tests/test_kms_core.py): tras
rotar, el hash del `.bin` no cambia y la KEK vieja desaparece de disco
([`core.py`](../src/kmssuite/kms/core.py:113)).

## 6. Decisiones y trade-offs

| Decisión | Por qué | Coste aceptado |
|---|---|---|
| TCP sin TLS | Laboratorio de 3 máquinas en red controlada | Token y datos viajan en claro por la red; nunca exponer fuera de LAN |
| Token compartido de un solo valor | Superficie mínima para la demo | Sin usuarios ni revocación; se compara en tiempo constante ([`kms/server.py`](../src/kmssuite/kms/server.py:19)) |
| Un hilo por conexión (`socketserver`) | Solo stdlib, sin dependencias async | Concurrencia limitada (suficiente para el laboratorio) |
| Cifrado por sobres | Rotar KEK sin recifrar datos en disco | Un archivo de metadatos por objeto |
| KCV de cada KEK en `state.json` | Detectar KEKs corrompidas o sustituidas | Una derivación extra por carga de KEK |
| AAD contextual (`obj_id`, sesión) | Detectar intercambio de objetos y replay | Ninguno relevante |
| DRBG determinista con semilla inyectable en tests | Pruebas sin aleatoriedad real | En servicio, el reseed forzado cada 2^20 llamadas es la única renovación ([`drbg.py`](../src/kmssuite/common/drbg.py:9)) |
| `hmac-sha1` fijado para WPA | Fidelidad al flujo de expansión de 802.11i | Hash legado; por eso `wpa_ptk` no vota en el benchmark ([`bench/report.py`](../src/kmssuite/bench/report.py:11)) |

## 7. Puntos de extensión

| Qué añadir | Cómo | Patrón de referencia |
|---|---|---|
| Nueva PRF/KDF | Entrada en [`PRFS`](../src/kmssuite/common/prf.py:35) con firma `(key, label, context, length) -> bytes` + test con vector conocido | [`tests/test_prf.py`](../tests/test_prf.py); el benchmark la recoge automáticamente |
| Nuevo backend de registro | Clase con `read()/write()` + rama en [`storage_from_env`](../src/kmssuite/prov/registry.py:76) | `FileStorage` / `EnvelopeStorage` |
| Nuevo servicio TCP | `make_handler(estado, …)` que devuelva `handle(sock, addr)` + `serve_forever` + config por `env()` | [`kms/server.py`](../src/kmssuite/kms/server.py:16) |
| Escenario de benchmark | Entrada en [`SCENARIOS`](../src/kmssuite/bench/run_bench.py:18) (`label`, `context`, `length`) | `kms_kcv`, `prov_session`, `wpa_ptk` |
| Herramienta de laboratorio | CLI con `argparse` y códigos de salida explícitos | [`tools/pcap_scan.py`](../src/kmssuite/tools/pcap_scan.py:22) (0 = ok, 1 = fuga) |

Reglas transversales al extender: todo fallo de integridad termina en `IntegrityError`;
las respuestas de red son opacas; el estado persistente se escribe con `atomic_write`;
los mensajes y logs van en español.

## 8. Tests como especificación

| Archivo | Garantía que fija |
|---|---|
| [`test_keywrap_aead.py`](../tests/test_keywrap_aead.py) | Vectores RFC 3394, detección de alteración, AAD de GCM |
| [`test_drbg.py`](../tests/test_drbg.py) | Determinismo, reseed, longitudes, seguridad entre hilos |
| [`test_prf.py`](../tests/test_prf.py) | Vectores HKDF/RFC 5869 y PMK IEEE 802.11i |
| [`test_framing_server.py`](../tests/test_framing_server.py) | `atomic_write`, roundtrip de tramas, errores de cierre |
| [`test_kms_core.py`](../tests/test_kms_core.py) | Rotación sin recifrar, KCV, permisos, ids peligrosos |
| [`test_kms_service.py`](../tests/test_kms_service.py) | CRUD por red, token incorrecto, opacidad de integridad |
| [`test_prov.py`](../tests/test_prov.py) | Sesión completa, clave distinta por sesión, rechazo por ICV |
| [`test_wpa.py`](../tests/test_wpa.py) | Handshake con cada PRF, abortar con passphrase equivocada |
| [`test_tamper.py`](../tests/test_tamper.py) | El proxy de alteración se detecta y rechaza |
| [`test_bench.py`](../tests/test_bench.py) | Formato CSV y regla de votación del informe |
| [`test_integration.py`](../tests/test_integration.py) | Flujo completo de los tres servicios y registro cifrado en reposo |

Ejecución: `make test` (o `python -m pytest` desde la raíz;
[`pyproject.toml`](../pyproject.toml:17) fija `testpaths` y `pythonpath`).