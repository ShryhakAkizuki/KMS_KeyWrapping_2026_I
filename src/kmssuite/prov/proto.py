"""Constantes y utilidades compartidas por servidor y cliente de provisión."""
from __future__ import annotations

import re

CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
SESSION_LABEL = b"prov-session"


def session_aad(sid: bytes, direction: bytes, counter: int) -> bytes:
    """direction: b'C' (cliente→servidor) o b'S' (servidor→cliente)."""
    if direction not in (b"C", b"S"):
        raise ValueError("dirección de sesión inválida")
    if counter < 0:
        raise ValueError("contador de sesión inválido")
    return sid + direction + counter.to_bytes(8, "big")
