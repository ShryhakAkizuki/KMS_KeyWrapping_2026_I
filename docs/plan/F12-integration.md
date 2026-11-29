# F12 — Integración entre los servicios

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, firmas de `docs/API.md`. **Prerrequisitos:** pistas A, B y C terminadas y fusionadas en `main` (F06–F11).
**Objetivo:** cerrar las dos flechas del diagrama de interconexión.
1. **KEK (Mini-KMS → Provisión):** el registro de KEK por cliente se guarda **cifrado en reposo con el núcleo `MiniKms`** (como librería local en M2). Así la rotación y el sobre de claves se reutilizan.
2. **PRF (banco → servicios):** `PRF_NAME` se toma de `config/selected_prf.env` (generado por F11) y lo usan Mini-KMS y Provisión; el handshake conserva `WPA_PRF=hmac-sha1`.

> **Por qué NO se usa el Mini-KMS por red para esto:** el transporte es TCP sin cifrar a propósito. Enviar el registro al KMS por la red expondría todas las KEK de clientes a un espía, justo lo que la demo de F09 dice evitar. Por eso el sobre se aplica localmente en M2. No cambies esto.

## Paso 1 — Añadir `EnvelopeStorage` a `src/kmssuite/prov/registry.py`
Haz estas dos ediciones con la herramienta de edición (no reescribas el archivo).

**Edición A.** Añade estos imports junto a los demás imports del archivo:
```python
from kmssuite.kms.core import MiniKms
```

**Edición B.** Inserta esta clase justo antes de `def storage_from_env():`:
```python
class EnvelopeStorage:
    """Registro cifrado en reposo con el núcleo MiniKms local (DEK por objeto + KEK maestra)."""

    OBJ = "prov-registry"

    def __init__(self, data_dir: str | Path, prf_name: str = "hmac-sha256"):
        self.kms = MiniKms(Path(data_dir) / "kms", prf_name=prf_name)

    def read(self) -> bytes | None:
        if not any(o["id"] == self.OBJ for o in self.kms.list_objects()):
            return None
        return self.kms.get(self.OBJ)

    def write(self, data: bytes) -> None:
        self.kms.put(self.OBJ, data, overwrite=True)
```
**Edición C.** Reemplaza el cuerpo de `storage_from_env` por:
```python
def storage_from_env():
    backend = env("REGISTRY_BACKEND", "file")
    data_dir = env("PROV_DATA_DIR", required=True)
    if backend == "file":
        return FileStorage(Path(data_dir) / "registry.json")
    if backend == "envelope":
        return EnvelopeStorage(data_dir, env("PRF_NAME", "hmac-sha256"))
    raise ValueError(f"REGISTRY_BACKEND desconocido: {backend} (usa file|envelope)")
```

## Paso 2 — Prueba de integración (copia tal cual)

```python
# FILE: tests/test_integration.py
import socket
import threading

import pytest
from kmssuite.common.server import make_server
from kmssuite.kms.client import KmsClient
from kmssuite.kms.core import MiniKms
from kmssuite.kms.server import make_handler as kms_handler
from kmssuite.prov.client import talk
from kmssuite.prov.registry import EnvelopeStorage, Registry
from kmssuite.prov.server import make_handler as prov_handler
from kmssuite.wpa.ap import make_handler as ap_handler
from kmssuite.wpa.handshake import derive_pmk, mac_bytes, run_supplicant


def _start(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_registro_cifrado_en_reposo_y_persistente(tmp_path):
    reg = Registry(EnvelopeStorage(tmp_path))
    kek = reg.register("c1")
    objs = tmp_path / "kms" / "objects"
    assert kek.hex().encode() not in (objs / "prov-registry.bin").read_bytes()      # no está en claro
    assert not (tmp_path / "registry.json").exists()
    reg2 = Registry(EnvelopeStorage(tmp_path))                                       # "reinicio"
    assert reg2.get("c1") == kek
    EnvelopeStorage(tmp_path).kms.rotate()                                           # rotar KEK del sobre
    assert Registry(EnvelopeStorage(tmp_path)).get("c1") == kek


def test_flujo_completo_tres_servicios(tmp_path):
    # Mini-KMS
    kms_srv = _start(make_server("127.0.0.1", 0, kms_handler(MiniKms(tmp_path / "k"), "tok")))
    kc = KmsClient("127.0.0.1", kms_srv.server_address[1], "tok", timeout=5)
    kc.put("f", b"datos"); kc.rotate()
    assert kc.get("f") == b"datos"
    # Provisión con registro en sobre
    reg = Registry(EnvelopeStorage(tmp_path / "p", "hkdf-sha256"))
    kek = reg.register("c1")
    prov_srv = _start(make_server("127.0.0.1", 0, prov_handler(reg, "hkdf-sha256")))
    replies, _ = talk("127.0.0.1", prov_srv.server_address[1], "c1", kek, [b"hola"])
    assert replies == [b"ECO: hola"]
    # Handshake WPA2
    pmk = derive_pmk("frase-integracion", "KmsLab")
    aa, spa = mac_bytes("aa:bb:cc:00:00:01"), mac_bytes("aa:bb:cc:00:00:02")
    ap_srv = _start(make_server("127.0.0.1", 0, ap_handler(pmk, aa, spa, "hmac-sha1")))
    with socket.create_connection(("127.0.0.1", ap_srv.server_address[1]), timeout=5) as s:
        res = run_supplicant(s, pmk, aa, spa, "hmac-sha1")
    assert len(res.gtk) == 16
    for s in (kms_srv, prov_srv, ap_srv):
        s.shutdown(); s.server_close()
```

## Paso 3 — Cargar `selected_prf.env` en los scripts locales
No hace falta código: `deploy/deploy.sh` (F14) lee `config/selected_prf.env`. Para uso local: `set -a; source config/selected_prf.env; set +a`.

## Verificación
```bash
.venv/bin/python -m pytest 2>&1 | tail -5          # toda la suite en verde
grep -n "EnvelopeStorage\|envelope" src/kmssuite/prov/registry.py | head
```
La suite completa debe pasar (el número exacto depende de las fases hechas; ninguna debe fallar).

## Al terminar
Añade a `docs/API.md`:
```
prov/registry.py: EnvelopeStorage(data_dir, prf_name="hmac-sha256"){read(),write(bytes),.kms:MiniKms} ; storage_from_env() acepta REGISTRY_BACKEND=file|envelope
```
Marca F12 `[x]` y commit `F12: integración`.
