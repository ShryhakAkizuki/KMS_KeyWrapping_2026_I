# F04 — PRFs intercambiables

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F02.
**Objetivo:** una sola función `derive(name, key, label, context, length)` con tres PRFs candidatas, para poder compararlas en el banco de pruebas (F11) y usarlas en los tres servicios.

| Nombre | Construcción |
|---|---|
| `hmac-sha1` | PRF de IEEE 802.11i: concatena `HMAC-SHA1(key, label‖0x00‖context‖i)` con contador `i` de 1 byte desde 0 |
| `hmac-sha256` | La misma construcción con SHA-256 |
| `hkdf-sha256` | HKDF (RFC 5869) con `salt=label`, `info=context` |

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/common/prf.py
"""PRFs/KDFs intercambiables. Firma común: derive(name, key, label, context, length)."""
from __future__ import annotations

import hashlib
import hmac
import math
from typing import Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _counter_prf(hash_ctor):
    digest_size = hash_ctor().digest_size

    def prf(key: bytes, label: bytes, context: bytes, length: int) -> bytes:
        blocks = math.ceil(length / digest_size)
        if length <= 0 or blocks > 255:
            raise ValueError("longitud de salida fuera de rango")
        out = b"".join(
            hmac.new(key, label + b"\x00" + context + bytes([i]), hash_ctor).digest()
            for i in range(blocks)
        )
        return out[:length]

    return prf


def _hkdf_sha256(key: bytes, label: bytes, context: bytes, length: int) -> bytes:
    if length <= 0 or length > 255 * 32:
        raise ValueError("longitud de salida fuera de rango")
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=label, info=context).derive(key)


PRFS: dict[str, Callable[[bytes, bytes, bytes, int], bytes]] = {
    "hmac-sha1": _counter_prf(hashlib.sha1),
    "hmac-sha256": _counter_prf(hashlib.sha256),
    "hkdf-sha256": _hkdf_sha256,
}


def derive(name: str, key: bytes, label: bytes, context: bytes, length: int) -> bytes:
    try:
        fn = PRFS[name]
    except KeyError:
        raise ValueError(f"PRF desconocida: {name}. Opciones: {sorted(PRFS)}") from None
    return fn(key, label, context, length)
```

```python
# FILE: tests/test_prf.py
import hashlib
import hmac

import pytest
from kmssuite.common.prf import PRFS, derive


def test_hkdf_rfc5869_caso1():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    exp = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    assert derive("hkdf-sha256", ikm, salt, info, 42) == exp


def test_pmk_vector_ieee_80211i():
    pmk = hashlib.pbkdf2_hmac("sha1", b"password", b"IEEE", 4096, 32)
    assert pmk.hex() == "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"


def test_hmac_sha1_construccion_80211i_manual():
    key, label, ctx = b"k" * 32, b"Pairwise key expansion", b"c" * 76
    raw = b"".join(hmac.new(key, label + b"\x00" + ctx + bytes([i]), hashlib.sha1).digest() for i in range(3))
    assert derive("hmac-sha1", key, label, ctx, 48) == raw[:48]


@pytest.mark.parametrize("name", sorted(PRFS))
def test_propiedades_generales(name):
    a = derive(name, b"k" * 32, b"lab", b"ctx", 48)
    assert len(a) == 48
    assert a == derive(name, b"k" * 32, b"lab", b"ctx", 48)          # determinista
    assert a != derive(name, b"j" * 32, b"lab", b"ctx", 48)          # depende de la clave
    assert a != derive(name, b"k" * 32, b"lab2", b"ctx", 48)         # depende de la etiqueta
    assert a != derive(name, b"k" * 32, b"lab", b"ctx2", 48)         # depende del contexto
    assert derive(name, b"k" * 32, b"lab", b"ctx", 16) == a[:16]     # prefijo consistente


def test_errores():
    with pytest.raises(ValueError):
        derive("md5", b"k", b"l", b"c", 16)
    with pytest.raises(ValueError):
        derive("hmac-sha256", b"k", b"l", b"c", 0)
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_prf.py 2>&1 | tail -5
```
Debe terminar con `7 passed` (3 de ellos de la parametrización).

## Al terminar
Añade a `docs/API.md`:
```
common/prf.py: PRFS: dict[str, fn] con claves "hmac-sha1","hmac-sha256","hkdf-sha256"
               derive(name, key, label, context, length)->bytes     # label y context son bytes
```
Marca F04 `[x]` y commit `F04: PRFs`.
