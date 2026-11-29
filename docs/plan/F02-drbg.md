# F02 — HMAC_DRBG (aleatoriedad confiable) y config

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F01.
**Objetivo:** PRNG basado en HMAC-SHA256 siguiendo NIST SP 800-90A (HMAC_DRBG), sembrado con `os.urandom`, seguro entre hilos; helpers de configuración por entorno.

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/common/drbg.py
"""HMAC_DRBG (NIST SP 800-90A) con SHA-256, sembrado desde os.urandom."""
from __future__ import annotations

import hashlib
import hmac
import os
import threading

_RESEED_INTERVAL = 1 << 20     # llamadas a generate antes de reseed forzado
_MAX_REQUEST = 1 << 16         # bytes máximos por llamada


class HmacDrbg:
    def __init__(self, seed: bytes | None = None, personalization: bytes = b""):
        if seed is None:
            seed = os.urandom(48)  # 32 B de entropía + 16 B de nonce
        if len(seed) < 32:
            raise ValueError("la semilla debe tener al menos 32 bytes")
        self._k = b"\x00" * 32
        self._v = b"\x01" * 32
        self._lock = threading.Lock()
        self._update(seed + personalization)
        self._counter = 1

    @staticmethod
    def _hmac(key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, hashlib.sha256).digest()

    def _update(self, data: bytes = b"") -> None:
        self._k = self._hmac(self._k, self._v + b"\x00" + data)
        self._v = self._hmac(self._k, self._v)
        if data:
            self._k = self._hmac(self._k, self._v + b"\x01" + data)
            self._v = self._hmac(self._k, self._v)

    def reseed(self, entropy: bytes | None = None, additional: bytes = b"") -> None:
        if entropy is None:
            entropy = os.urandom(32)
        with self._lock:
            self._update(entropy + additional)
            self._counter = 1

    def generate(self, n: int, additional: bytes = b"") -> bytes:
        if not 0 < n <= _MAX_REQUEST:
            raise ValueError("tamaño solicitado fuera de rango")
        with self._lock:
            if self._counter > _RESEED_INTERVAL:
                self._update(os.urandom(32))
                self._counter = 1
            if additional:
                self._update(additional)
            out = b""
            while len(out) < n:
                self._v = self._hmac(self._k, self._v)
                out += self._v
            self._update(additional)
            self._counter += 1
            return out[:n]


_default: HmacDrbg | None = None
_default_lock = threading.Lock()


def get_drbg() -> HmacDrbg:
    """Instancia global compartida (perezosa, segura entre hilos)."""
    global _default
    with _default_lock:
        if _default is None:
            _default = HmacDrbg()
        return _default


def random_bytes(n: int) -> bytes:
    return get_drbg().generate(n)
```

```python
# FILE: src/kmssuite/common/config.py
"""Lectura de configuración desde variables de entorno."""
from __future__ import annotations

import os


def env(name: str, default: str | None = None, required: bool = False) -> str | None:
    value = os.environ.get(name, default)
    if required and (value is None or value == ""):
        raise RuntimeError(f"Falta la variable de entorno {name}")
    return value


def env_int(name: str, default: int) -> int:
    return int(env(name, str(default)))
```

```python
# FILE: tests/test_drbg.py
import pytest
from kmssuite.common.drbg import HmacDrbg, get_drbg, random_bytes

SEED = bytes(range(48))


def test_determinista_con_misma_semilla():
    assert HmacDrbg(SEED).generate(64) == HmacDrbg(SEED).generate(64)


def test_semillas_distintas_dan_salidas_distintas():
    assert HmacDrbg(SEED).generate(32) != HmacDrbg(bytes(48)).generate(32)


def test_llamadas_sucesivas_difieren():
    d = HmacDrbg(SEED)
    assert d.generate(32) != d.generate(32)


def test_longitudes():
    d = HmacDrbg()
    for n in (1, 16, 31, 32, 33, 100, 1000):
        assert len(d.generate(n)) == n


def test_reseed_cambia_salida():
    a, b = HmacDrbg(SEED), HmacDrbg(SEED)
    b.reseed(b"x" * 32)
    assert a.generate(32) != b.generate(32)


def test_additional_input_cambia_salida():
    assert HmacDrbg(SEED).generate(32) != HmacDrbg(SEED).generate(32, additional=b"a")


def test_errores():
    with pytest.raises(ValueError):
        HmacDrbg(b"corta")
    with pytest.raises(ValueError):
        HmacDrbg().generate(0)


def test_monobit_aproximado():
    data = HmacDrbg().generate(10000)
    ones = sum(bin(x).count("1") for x in data)
    assert 0.48 < ones / (len(data) * 8) < 0.52


def test_singleton_y_helper():
    assert get_drbg() is get_drbg()
    assert len(random_bytes(16)) == 16
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_drbg.py 2>&1 | tail -5
```
Debe terminar con `9 passed`.

## Al terminar
Añade a `docs/API.md`:
```
common/drbg.py:   class HmacDrbg(seed=None, personalization=b"") ; .generate(n, additional=b"")->bytes ; .reseed(entropy=None, additional=b"")
                  get_drbg()->HmacDrbg (singleton) ; random_bytes(n)->bytes
common/config.py: env(name, default=None, required=False)->str|None ; env_int(name, default)->int
```
Marca F02 `[x]` y haz commit `F02: HMAC_DRBG`.
