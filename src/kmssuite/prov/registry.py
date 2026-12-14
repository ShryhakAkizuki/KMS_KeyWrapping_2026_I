"""Registro de KEK por cliente con almacenamiento intercambiable."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from kmssuite.common.drbg import HmacDrbg, get_drbg
from kmssuite.common.fsutil import atomic_write
from kmssuite.common.settings import Settings
from kmssuite.kms.core import MiniKms
from kmssuite.prov.proto import CLIENT_ID_RE


class FileStorage:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        # MOD-2/2.2: en Windows Path.mkdir(mode=...) no lanza error; solo ignora el modo (lo gobierna la ACL del directorio).
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def read(self) -> bytes | None:
        return self.path.read_bytes() if self.path.exists() else None

    def write(self, data: bytes) -> None:
        atomic_write(self.path, data)


class EnvelopeStorage:
    """Registro cifrado en reposo por MiniKms local (DEK por objeto)."""

    OBJ = "prov-registry"

    def __init__(self, data_dir: str | Path, prf_name: str = "hmac-sha256"):
        self.kms = MiniKms(Path(data_dir) / "kms", prf_name=prf_name)

    def read(self) -> bytes | None:
        if not any(obj["id"] == self.OBJ for obj in self.kms.list_objects()):
            return None
        return self.kms.get(self.OBJ)

    def write(self, data: bytes) -> None:
        self.kms.put(self.OBJ, data, overwrite=True)


class Registry:
    def __init__(self, storage: FileStorage | EnvelopeStorage, drbg: HmacDrbg | None = None):
        self.storage = storage
        self.drbg = drbg or get_drbg()
        self._lock = threading.Lock()

    def _load(self) -> dict:
        raw = self.storage.read()
        return json.loads(raw) if raw else {}

    def register(self, client_id: str) -> bytes:
        if not CLIENT_ID_RE.fullmatch(client_id):
            raise ValueError("client_id inválido")
        with self._lock:
            data = self._load()
            if client_id in data:
                raise ValueError("el cliente ya está registrado")
            kek = self.drbg.generate(32)
            data[client_id] = {"kek": kek.hex()}
            self.storage.write(json.dumps(data).encode())
            return kek

    def get(self, client_id: str) -> bytes | None:
        with self._lock:
            entry = self._load().get(client_id)
        return bytes.fromhex(entry["kek"]) if entry else None

    def list_ids(self) -> list[str]:
        with self._lock:
            return sorted(self._load())


def storage_from_settings(settings: Settings) -> FileStorage | EnvelopeStorage:
    """Construye el almacenamiento del registro desde la configuración centralizada."""
    backend = settings.get("registry_backend", "file")
    data_dir = settings.require("prov_data_dir")
    if backend == "file":
        return FileStorage(Path(data_dir) / "registry.json")
    if backend == "envelope":
        return EnvelopeStorage(data_dir, settings.get("prf_name", "hmac-sha256"))
    raise ValueError(f"registry_backend desconocido: {backend} (usa file|envelope)")


def storage_from_env() -> FileStorage | EnvelopeStorage:
    """DEPRECCADO (MOD-1): usar storage_from_settings(load_settings("prov"))."""
    from kmssuite.common.settings import load_settings

    return storage_from_settings(load_settings("prov"))
