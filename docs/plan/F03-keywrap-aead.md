# F03 — AES Key Wrap (RFC 3394) y AES-GCM

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F02.
**Objetivo:** envolver/desenvolver claves verificando el ICV, y cifrado autenticado AES-GCM. Ambos con una única excepción de integridad.

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/common/keywrap.py
"""AES Key Wrap (RFC 3394). El ICV (0xA6A6A6A6A6A6A6A6) lo verifica la librería al desenvolver."""
from __future__ import annotations

from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)


class IntegrityError(Exception):
    """Fallo de integridad: ICV, tag GCM o MIC inválidos. Siempre se rechaza."""


def wrap_key(kek: bytes, key: bytes) -> bytes:
    if len(kek) not in (16, 24, 32):
        raise ValueError("la KEK debe medir 16, 24 o 32 bytes")
    if len(key) < 16 or len(key) % 8 != 0:
        raise ValueError("la clave a envolver debe medir >=16 bytes y ser múltiplo de 8")
    return aes_key_wrap(kek, key)


def unwrap_key(kek: bytes, wrapped: bytes) -> bytes:
    if len(kek) not in (16, 24, 32):
        raise ValueError("la KEK debe medir 16, 24 o 32 bytes")
    try:
        return aes_key_unwrap(kek, wrapped)
    except InvalidUnwrap as exc:
        raise IntegrityError("ICV inválido: clave alterada o KEK incorrecta") from exc
```

```python
# FILE: src/kmssuite/common/aead.py
"""AES-GCM con nonce aleatorio de 96 bits. Formato: nonce(12) || ciphertext || tag(16)."""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from kmssuite.common.keywrap import IntegrityError

NONCE_LEN = 12
TAG_LEN = 16


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise IntegrityError("bloque AES-GCM demasiado corto")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as exc:
        raise IntegrityError("tag AES-GCM inválido: datos alterados o clave incorrecta") from exc
```

```python
# FILE: tests/test_keywrap_aead.py
import pytest
from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.keywrap import IntegrityError, unwrap_key, wrap_key


def test_rfc3394_128bit():  # RFC 3394 §4.1
    kek = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    key = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    exp = bytes.fromhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
    assert wrap_key(kek, key) == exp
    assert unwrap_key(kek, exp) == key


def test_rfc3394_256kek_256key():  # RFC 3394 §4.6
    kek = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    key = bytes.fromhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
    exp = bytes.fromhex(
        "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"
    )
    assert wrap_key(kek, key) == exp
    assert unwrap_key(kek, exp) == key


def test_unwrap_detecta_alteracion():
    kek, key = bytes(32), bytes(range(32))
    w = bytearray(wrap_key(kek, key))
    w[5] ^= 0x01
    with pytest.raises(IntegrityError):
        unwrap_key(kek, bytes(w))


def test_unwrap_kek_incorrecta_y_longitud_mala():
    w = wrap_key(bytes(32), bytes(range(32)))
    with pytest.raises(IntegrityError):
        unwrap_key(b"\x01" * 32, w)
    with pytest.raises(IntegrityError):
        unwrap_key(bytes(32), b"corto")


def test_argumentos_invalidos():
    with pytest.raises(ValueError):
        wrap_key(b"x" * 10, bytes(32))
    with pytest.raises(ValueError):
        wrap_key(bytes(32), bytes(15))


def test_gcm_roundtrip_y_aad():
    k = bytes(32)
    blob = seal(k, b"hola", aad=b"id1")
    assert open_sealed(k, blob, aad=b"id1") == b"hola"
    with pytest.raises(IntegrityError):
        open_sealed(k, blob, aad=b"id2")


def test_gcm_alteracion_y_nonces_distintos():
    k = bytes(32)
    b1, b2 = seal(k, b"x"), seal(k, b"x")
    assert b1 != b2
    t = bytearray(b1)
    t[-1] ^= 1
    with pytest.raises(IntegrityError):
        open_sealed(k, bytes(t))
    with pytest.raises(IntegrityError):
        open_sealed(k, b"\x00" * 5)
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_keywrap_aead.py 2>&1 | tail -5
```
Debe terminar con `7 passed`. Los vectores RFC 3394 pasan solo si el Key Wrap es correcto.

## Al terminar
Añade a `docs/API.md`:
```
common/keywrap.py: class IntegrityError(Exception) ; wrap_key(kek, key)->bytes ; unwrap_key(kek, wrapped)->bytes   # lanza IntegrityError si falla ICV
common/aead.py:    seal(key, plaintext, aad=b"")->bytes ; open_sealed(key, blob, aad=b"")->bytes  # nonce(12)||ct||tag ; lanza IntegrityError
```
Marca F03 `[x]` y commit `F03: key wrap y aes-gcm`.
