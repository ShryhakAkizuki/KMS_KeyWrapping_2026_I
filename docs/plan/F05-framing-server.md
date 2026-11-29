# F05 — Framing TCP, servidor base y escritura atómica

**Lee:** AGENTS.md, docs/ARCHITECTURE.md. **Prerrequisitos:** F01.
**Objetivo:** un único formato de mensaje, un servidor TCP con hilos y la escritura atómica de archivos, reutilizados por los tres servicios.

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/common/framing.py
"""Trama = 4 bytes longitud (big-endian) + JSON UTF-8. Binarios en base64."""
from __future__ import annotations

import base64
import json
import socket
import struct

MAX_FRAME = 64 * 1024 * 1024


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def send_msg(sock: socket.socket, obj: dict) -> None:
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ValueError("trama demasiado grande")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexión cerrada por el otro extremo")
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket) -> dict:
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ValueError("trama demasiado grande")
    obj = json.loads(recv_exact(sock, length).decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("la trama debe ser un objeto JSON")
    return obj
```

```python
# FILE: src/kmssuite/common/server.py
"""Servidor TCP con un hilo por conexión. handle(sock, addr) contiene la lógica del servicio."""
from __future__ import annotations

import logging
import socketserver
from typing import Callable

log = logging.getLogger("kmssuite.server")


def make_server(host: str, port: int, handle: Callable, timeout: float = 30.0):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(timeout)
            try:
                handle(self.request, self.client_address)
            except (ConnectionError, TimeoutError, ValueError, KeyError) as exc:
                log.warning("conexión %s terminada: %s", self.client_address, type(exc).__name__)
            except Exception:  # no filtrar detalles al cliente; sí registrarlos
                log.exception("error inesperado atendiendo %s", self.client_address)

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    return Server((host, port), Handler)


def serve_forever(host: str, port: int, handle: Callable) -> None:
    with make_server(host, port, handle) as srv:
        log.info("escuchando en %s:%s", host, port)
        srv.serve_forever()
```

```python
# FILE: src/kmssuite/common/fsutil.py
"""Escritura atómica de archivos (compartida por Mini-KMS y Provisión)."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def atomic_write(path: str | Path, data: bytes, mode: int = 0o600) -> None:
    """Escribe en un temporal del mismo directorio, fsync y os.replace (nunca deja un archivo a medias)."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
```

```python
# FILE: tests/test_framing_server.py
import socket
import stat
import threading

import pytest
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.fsutil import atomic_write
from kmssuite.common.server import make_server


def test_atomic_write_permisos_y_reemplazo(tmp_path):
    p = tmp_path / "k.bin"
    atomic_write(p, b"uno")
    atomic_write(p, b"dos")
    assert p.read_bytes() == b"dos"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert [f.name for f in tmp_path.iterdir()] == ["k.bin"]   # sin temporales sobrantes


def test_roundtrip_socketpair():
    a, b = socket.socketpair()
    send_msg(a, {"x": 1, "d": b64e(b"\x00\xff")})
    got = recv_msg(b)
    assert got["x"] == 1 and b64d(got["d"]) == b"\x00\xff"


def test_cierre_y_trama_invalida():
    a, b = socket.socketpair()
    a.close()
    with pytest.raises(ConnectionError):
        recv_msg(b)
    c, d = socket.socketpair()
    c.sendall(b"\xff\xff\xff\xff")
    with pytest.raises(ValueError):
        recv_msg(d)


def test_servidor_eco():
    def handle(sock, addr):
        send_msg(sock, recv_msg(sock))

    srv = make_server("127.0.0.1", 0, handle)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            send_msg(s, {"hola": "mundo"})
            assert recv_msg(s) == {"hola": "mundo"}
    finally:
        srv.shutdown()
        srv.server_close()
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_framing_server.py 2>&1 | tail -5
```
Debe terminar con `4 passed`.

## Al terminar
Añade a `docs/API.md`:
```
common/framing.py: b64e(bytes)->str ; b64d(str)->bytes ; send_msg(sock, dict) ; recv_msg(sock)->dict ; recv_exact(sock, n)->bytes
common/fsutil.py:  atomic_write(path, data, mode=0o600)   # temporal + fsync + os.replace
common/server.py:  make_server(host, port, handle, timeout=30.0)->ThreadingTCPServer (usa srv.server_address[1] con port=0)
                   serve_forever(host, port, handle) ; handle(sock, addr) es la lógica del servicio
```
Marca F05 `[x]` y commit `F05: framing y servidor base`.
