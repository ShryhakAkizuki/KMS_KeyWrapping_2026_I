"""Constantes y utilidades compartidas por servidor y cliente de provisión."""
from __future__ import annotations

import re

CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
SESSION_LABEL = b"prov-session"


def session_aad(sid: bytes, direction: bytes, counter: int) -> bytes:
    """direction: b'C' (cliente→servidor) o b'S' (servidor→cliente)."""
    return sid + direction + counter.to_bytes(8, "big")
