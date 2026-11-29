# F06 — Mini-KMS: núcleo de cifrado por sobres

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, y de docs/API.md solo las firmas de `common/`. **Prerrequisitos:** F02–F04.
**Objetivo:** clase `MiniKms` que cifra archivos con una DEK aleatoria (AES-GCM), envuelve la DEK con la KEK activa (Key Wrap), y rota la KEK sin recifrar datos. Sin red todavía.

## Diseño en disco (`data_dir`)
```
state.json                     {"active_version": n, "prf": "hmac-sha256", "kcv": {"1": "a1b2c3d4"}}
keks/v{n}.key                  32 bytes aleatorios (0600)
objects/{id}.bin               nonce||ciphertext||tag   (AAD = id)
objects/{id}.dek.json          {"kek_version": n, "wrapped_dek": "<b64 de 40 bytes>"}
```
- KCV (key check value) = `derive(prf, kek, b"minikms-kcv", b"", 4).hex()`; detecta una KEK corrupta al cargarla.
- `id`: regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (evita *path traversal*).
- Rotación reanudable: 1) crea KEK n+1 y actualiza `state.json`; 2) reenvuelve cada DEK cuya versión ≠ activa; 3) borra las KEK antiguas solo cuando ningún objeto las referencia. Los `.bin` **no se tocan**.

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/kms/core.py
"""Mini-KMS: cifrado por sobres (envelope encryption) con rotación de KEK."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.drbg import HmacDrbg, get_drbg
from kmssuite.common.framing import b64d, b64e
from kmssuite.common.fsutil import atomic_write
from kmssuite.common.keywrap import IntegrityError, unwrap_key, wrap_key
from kmssuite.common.prf import derive

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class KmsError(Exception):
    """Error de uso (id inválido, objeto inexistente, ya existe...)."""


class MiniKms:
    def __init__(self, data_dir: str | Path, prf_name: str = "hmac-sha256", drbg: HmacDrbg | None = None):
        self.root = Path(data_dir)
        self.keks_dir = self.root / "keks"
        self.obj_dir = self.root / "objects"
        self.state_path = self.root / "state.json"
        for d in (self.root, self.keks_dir, self.obj_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.drbg = drbg or get_drbg()
        self._lock = threading.RLock()
        if self.state_path.exists():
            self.prf_name = self._read_state()["prf"]
        else:
            self.prf_name = prf_name
            self._write_state({"active_version": 0, "prf": prf_name, "kcv": {}})
            self._create_kek(1)

    # ---------- estado y KEK ----------
    def _read_state(self) -> dict:
        return json.loads(self.state_path.read_text())

    def _write_state(self, state: dict) -> None:
        atomic_write(self.state_path, json.dumps(state).encode())

    def _kcv(self, kek: bytes) -> str:
        return derive(self.prf_name, kek, b"minikms-kcv", b"", 4).hex()

    def _create_kek(self, version: int) -> None:
        kek = self.drbg.generate(32)
        atomic_write(self.keks_dir / f"v{version}.key", kek)
        state = self._read_state()
        state["kcv"][str(version)] = self._kcv(kek)
        state["active_version"] = version
        self._write_state(state)

    def _load_kek(self, version: int) -> bytes:
        path = self.keks_dir / f"v{version}.key"
        if not path.exists():
            raise KmsError(f"KEK v{version} no existe (¿retirada?)")
        kek = path.read_bytes()
        if self._kcv(kek) != self._read_state()["kcv"].get(str(version)):
            raise KmsError(f"KEK v{version} corrupta (KCV no coincide)")
        return kek

    @property
    def active_version(self) -> int:
        return self._read_state()["active_version"]

    # ---------- objetos ----------
    def _paths(self, obj_id: str) -> tuple[Path, Path]:
        if not _ID_RE.match(obj_id):
            raise KmsError("id inválido")
        return self.obj_dir / f"{obj_id}.bin", self.obj_dir / f"{obj_id}.dek.json"

    def put(self, obj_id: str, data: bytes, overwrite: bool = False) -> str:
        bin_path, meta_path = self._paths(obj_id)
        with self._lock:
            if meta_path.exists() and not overwrite:
                raise KmsError("el objeto ya existe")
            version = self.active_version
            dek = self.drbg.generate(32)
            atomic_write(bin_path, seal(dek, data, aad=obj_id.encode()))
            meta = {"kek_version": version, "wrapped_dek": b64e(wrap_key(self._load_kek(version), dek))}
            atomic_write(meta_path, json.dumps(meta).encode())  # el objeto "existe" cuando existe este archivo
        return obj_id

    def get(self, obj_id: str) -> bytes:
        bin_path, meta_path = self._paths(obj_id)
        if not meta_path.exists():
            raise KmsError("objeto inexistente")
        meta = json.loads(meta_path.read_text())
        dek = unwrap_key(self._load_kek(meta["kek_version"]), b64d(meta["wrapped_dek"]))  # IntegrityError si ICV falla
        return open_sealed(dek, bin_path.read_bytes(), aad=obj_id.encode())  # IntegrityError si GCM falla

    def list_objects(self) -> list[dict]:
        out = []
        for meta_path in sorted(self.obj_dir.glob("*.dek.json")):
            obj_id = meta_path.name[: -len(".dek.json")]
            meta = json.loads(meta_path.read_text())
            out.append({"id": obj_id, "kek_version": meta["kek_version"],
                        "size": (self.obj_dir / f"{obj_id}.bin").stat().st_size})
        return out

    # ---------- rotación ----------
    def rotate(self) -> int:
        with self._lock:
            self._create_kek(self.active_version + 1)
            self.rewrap_pending()
            return self.active_version

    def rewrap_pending(self) -> int:
        """Reenvuelve DEKs con versión antigua y retira KEK sin uso. Devuelve cuántas reenvolvió."""
        with self._lock:
            active = self.active_version
            new_kek = self._load_kek(active)
            count = 0
            for meta_path in self.obj_dir.glob("*.dek.json"):
                meta = json.loads(meta_path.read_text())
                if meta["kek_version"] == active:
                    continue
                dek = unwrap_key(self._load_kek(meta["kek_version"]), b64d(meta["wrapped_dek"]))
                meta = {"kek_version": active, "wrapped_dek": b64e(wrap_key(new_kek, dek))}
                atomic_write(meta_path, json.dumps(meta).encode())
                count += 1
            for key_path in self.keks_dir.glob("v*.key"):
                if int(key_path.stem[1:]) < active:
                    key_path.unlink()
            return count

    def status(self) -> dict:
        st = self._read_state()
        return {"active_version": st["active_version"], "prf": st["prf"], "objects": len(self.list_objects())}
```

```python
# FILE: tests/test_kms_core.py
import hashlib
import json
import os
import stat

import pytest
from kmssuite.common.keywrap import IntegrityError
from kmssuite.kms.core import KmsError, MiniKms


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_roundtrip(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a.txt", b"secreto")
    assert k.get("a.txt") == b"secreto"
    assert k.status()["objects"] == 1


def test_no_sobrescribe_sin_permiso(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"1")
    with pytest.raises(KmsError):
        k.put("a", b"2")
    k.put("a", b"2", overwrite=True)
    assert k.get("a") == b"2"


def test_ids_peligrosos(tmp_path):
    k = MiniKms(tmp_path)
    for bad in ("../x", "a/b", ".oculto", "", "x" * 65):
        with pytest.raises(KmsError):
            k.put(bad, b"x")


def test_rotacion_no_recifra_datos(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"hola")
    antes = sha(tmp_path / "objects" / "a.bin")
    assert k.active_version == 1
    assert k.rotate() == 2
    assert sha(tmp_path / "objects" / "a.bin") == antes          # el archivo cifrado no cambió
    assert json.loads((tmp_path / "objects" / "a.dek.json").read_text())["kek_version"] == 2
    assert k.get("a") == b"hola"
    assert not (tmp_path / "keks" / "v1.key").exists()            # KEK vieja retirada


def test_persistencia_entre_instancias(tmp_path):
    MiniKms(tmp_path).put("a", b"x")
    k2 = MiniKms(tmp_path)
    assert k2.get("a") == b"x"


def test_dek_alterada_se_rechaza(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"x")
    p = tmp_path / "objects" / "a.dek.json"
    meta = json.loads(p.read_text())
    import base64
    raw = bytearray(base64.b64decode(meta["wrapped_dek"]))
    raw[3] ^= 1
    meta["wrapped_dek"] = base64.b64encode(bytes(raw)).decode()
    p.write_text(json.dumps(meta))
    with pytest.raises(IntegrityError):
        k.get("a")


def test_ciphertext_alterado_se_rechaza(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"x" * 100)
    p = tmp_path / "objects" / "a.bin"
    data = bytearray(p.read_bytes())
    data[20] ^= 1
    p.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        k.get("a")


def test_intercambiar_objetos_se_detecta_por_aad(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"AAAA")
    k.put("b", b"BBBB")
    (tmp_path / "objects" / "a.bin").write_bytes((tmp_path / "objects" / "b.bin").read_bytes())
    (tmp_path / "objects" / "a.dek.json").write_bytes((tmp_path / "objects" / "b.dek.json").read_bytes())
    with pytest.raises(IntegrityError):
        k.get("a")


def test_kek_corrupta_detectada_por_kcv(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"x")
    (tmp_path / "keks" / "v1.key").write_bytes(os.urandom(32))
    with pytest.raises(KmsError):
        k.get("a")


def test_permisos(tmp_path):
    k = MiniKms(tmp_path)
    k.put("a", b"x")
    mode = stat.S_IMODE((tmp_path / "keks" / "v1.key").stat().st_mode)
    assert mode == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) in (0o700, 0o755, 0o775)  # tmp_path lo crea pytest
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_kms_core.py 2>&1 | tail -8
```
Debe terminar con `10 passed`.

## Al terminar
Añade a `docs/API.md`:
```
kms/core.py: class KmsError ; class MiniKms(data_dir, prf_name="hmac-sha256", drbg=None)
             .put(obj_id, data, overwrite=False)->str ; .get(obj_id)->bytes (IntegrityError si se alteró) ; .list_objects()->[{id,kek_version,size}]
             .rotate()->int (nueva versión) ; .rewrap_pending()->int ; .status()->{active_version,prf,objects} ; .active_version (prop)
```
Marca F06 `[x]` y commit `F06: mini-kms core`.
