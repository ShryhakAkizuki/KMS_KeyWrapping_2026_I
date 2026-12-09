# F08 — Servicio de provisión de claves

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, firmas de `docs/API.md`. **Prerrequisitos:** F02–F05 (no depende del Mini-KMS).
**Objetivo:** el servidor entrega una clave de sesión envuelta con la KEK del cliente; el cliente la desenvuelve verificando el ICV; después hablan con AES-GCM. Cualquier alteración ⇒ rechazo.

## Los 5 pasos del diagrama → mensajes
1. **Generar:** servidor: `seed = drbg.generate(32)`; `session_key = derive(PRF_NAME, seed, b"prov-session", client_id‖sid, 32)`.
2. **Envolver:** `wrapped = wrap_key(KEK_cliente, session_key)` (40 bytes).
3. **Enviar por la red:** `C→S {"type":"hello","client_id":"c1"}` · `S→C {"type":"key","sid":b64(16B),"wrapped":b64}`; si el cliente no existe: `{"type":"error","error":"cliente desconocido"}`.
4. **Desenvolver y verificar ICV:** cliente `unwrap_key`; si falla → `C→S {"type":"reject","reason":"icv"}` y se cierra; si ok → `C→S {"type":"ready"}`.
5. **Comunicar con AES-GCM:** `{"type":"msg","ct":b64(seal(key, texto, aad))}` con `aad = sid ‖ dirección(b"C"|b"S") ‖ contador(8B BE)`; el contador evita repetición y reordenamiento. El servidor responde `b"ECO: " + texto`. Cierre: `{"type":"bye"}`.

**Registro de clientes:** `registry.json` = `{"c1": {"kek": "<hex>"}}`, una KEK de 32 bytes por cliente, entregada fuera de banda (archivo `.kek`).

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/prov/proto.py
"""Constantes y utilidades compartidas por servidor y cliente de provisión."""
from __future__ import annotations

import re

CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
SESSION_LABEL = b"prov-session"


def session_aad(sid: bytes, direction: bytes, counter: int) -> bytes:
    """direction: b'C' (cliente→servidor) o b'S' (servidor→cliente)."""
    return sid + direction + counter.to_bytes(8, "big")
```

```python
# FILE: src/kmssuite/prov/registry.py
"""Registro de KEK por cliente. El almacenamiento es intercambiable (archivo ahora; KMS en F12)."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from kmssuite.common.config import env
from kmssuite.common.drbg import HmacDrbg, get_drbg
from kmssuite.common.fsutil import atomic_write
from kmssuite.prov.proto import CLIENT_ID_RE


class FileStorage:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def read(self) -> bytes | None:
        return self.path.read_bytes() if self.path.exists() else None

    def write(self, data: bytes) -> None:
        atomic_write(self.path, data)


class Registry:
    def __init__(self, storage, drbg: HmacDrbg | None = None):
        self.storage = storage
        self.drbg = drbg or get_drbg()
        self._lock = threading.Lock()

    def _load(self) -> dict:
        raw = self.storage.read()
        return json.loads(raw) if raw else {}

    def register(self, client_id: str) -> bytes:
        if not CLIENT_ID_RE.match(client_id):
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


def storage_from_env():
    backend = env("REGISTRY_BACKEND", "file")
    if backend == "file":
        return FileStorage(Path(env("PROV_DATA_DIR", required=True)) / "registry.json")
    raise NotImplementedError(f"REGISTRY_BACKEND={backend} se implementa en F12")
```

```python
# FILE: src/kmssuite/prov/server.py
"""Servidor de provisión. Variables: PROV_DATA_DIR, PROV_PORT, PROV_BIND, PRF_NAME, REGISTRY_BACKEND."""
from __future__ import annotations

import logging

from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.config import env, env_int
from kmssuite.common.drbg import HmacDrbg, get_drbg
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.keywrap import IntegrityError, wrap_key
from kmssuite.common.prf import derive
from kmssuite.common.server import serve_forever
from kmssuite.prov.proto import SESSION_LABEL, session_aad
from kmssuite.prov.registry import Registry, storage_from_env

log = logging.getLogger("kmssuite.prov")


def make_handler(registry: Registry, prf_name: str, drbg: HmacDrbg | None = None):
    drbg = drbg or get_drbg()

    def handle(sock, addr):
        hello = recv_msg(sock)
        if hello.get("type") != "hello":
            return
        client_id = str(hello.get("client_id", ""))
        kek = registry.get(client_id)
        if kek is None:
            log.warning("cliente desconocido %r desde %s", client_id, addr)
            send_msg(sock, {"type": "error", "error": "cliente desconocido"})
            return
        sid = drbg.generate(16)
        seed = drbg.generate(32)
        key = derive(prf_name, seed, SESSION_LABEL, client_id.encode() + sid, 32)       # 1. generar
        wrapped = wrap_key(kek, key)                                                      # 2. envolver
        send_msg(sock, {"type": "key", "sid": b64e(sid), "wrapped": b64e(wrapped)})       # 3. enviar
        ack = recv_msg(sock)                                                              # 4. cliente verifica ICV
        if ack.get("type") != "ready":
            log.warning("cliente %s RECHAZÓ la clave (%s)", client_id, ack.get("reason"))
            return
        n_in = n_out = 0
        while True:                                                                       # 5. AES-GCM
            msg = recv_msg(sock)
            if msg.get("type") != "msg":
                return                                                                    # "bye" u otro: cerrar
            try:
                plain = open_sealed(key, b64d(msg["ct"]), aad=session_aad(sid, b"C", n_in))
            except IntegrityError:
                log.warning("mensaje alterado/repetido de %s: sesión cerrada", client_id)
                return
            n_in += 1
            reply = seal(key, b"ECO: " + plain, aad=session_aad(sid, b"S", n_out))
            n_out += 1
            send_msg(sock, {"type": "msg", "ct": b64e(reply)})

    return handle


def main() -> None:
    logging.basicConfig(level=env("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(message)s")
    registry = Registry(storage_from_env())
    serve_forever(env("PROV_BIND", "0.0.0.0"), env_int("PROV_PORT", 9002),
                  make_handler(registry, env("PRF_NAME", "hmac-sha256")))


if __name__ == "__main__":
    main()
```

```python
# FILE: src/kmssuite/prov/client.py
"""Cliente de provisión. Uso: python -m kmssuite.prov.client --host H --client-id c1 --kek-file c1.kek --msg hola"""
from __future__ import annotations

import argparse
import socket
import sys
from pathlib import Path

from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.keywrap import IntegrityError, unwrap_key
from kmssuite.prov.proto import session_aad


class KeyRejected(Exception):
    """La clave recibida se rechazó (ICV inválido, cliente desconocido, respuesta inesperada)."""


def talk(host: str, port: int, client_id: str, kek: bytes, messages: list[bytes]) -> tuple[list[bytes], bytes]:
    """Devuelve (respuestas, clave_de_sesión)."""
    with socket.create_connection((host, port), timeout=10) as sock:
        send_msg(sock, {"type": "hello", "client_id": client_id})
        resp = recv_msg(sock)
        if resp.get("type") != "key":
            raise KeyRejected(f"el servidor respondió: {resp.get('error', resp.get('type'))}")
        try:
            sid = b64d(resp["sid"])
            key = unwrap_key(kek, b64d(resp["wrapped"]))
        except (IntegrityError, ValueError, KeyError):
            send_msg(sock, {"type": "reject", "reason": "icv"})
            raise KeyRejected("ICV inválido: la clave fue alterada en tránsito o la KEK no corresponde") from None
        send_msg(sock, {"type": "ready"})
        replies: list[bytes] = []
        for i, text in enumerate(messages):
            send_msg(sock, {"type": "msg", "ct": b64e(seal(key, text, aad=session_aad(sid, b"C", i)))})
            reply = recv_msg(sock)
            replies.append(open_sealed(key, b64d(reply["ct"]), aad=session_aad(sid, b"S", i)))
        send_msg(sock, {"type": "bye"})
    return replies, key


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=9002)
    ap.add_argument("--client-id", required=True)
    ap.add_argument("--kek-file", required=True)
    ap.add_argument("--msg", action="append", default=[])
    ap.add_argument("--debug-print-key", action="store_true", help="SOLO para la demo de pcap (F09)")
    args = ap.parse_args(argv)
    kek = bytes.fromhex(Path(args.kek_file).read_text().strip())
    try:
        replies, key = talk(args.host, args.port, args.client_id, kek, [m.encode() for m in args.msg])
    except KeyRejected as exc:
        print(f"RECHAZADA: {exc}", file=sys.stderr)
        return 3
    for r in replies:
        print(r.decode())
    print("OK: clave de sesión recibida y verificada")
    if args.debug_print_key:
        print("SESSION_KEY_HEX=" + key.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

```python
# FILE: src/kmssuite/prov/registry_cli.py
"""Administración del registro: python -m kmssuite.prov.registry_cli register c1 --out c1.kek | list"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from kmssuite.prov.registry import Registry, storage_from_env


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register"); r.add_argument("client_id"); r.add_argument("--out", required=True)
    sub.add_parser("list")
    args = ap.parse_args(argv)
    reg = Registry(storage_from_env())
    if args.cmd == "register":
        try:
            kek = reg.register(args.client_id)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(kek.hex() + "\n")
        print(f"cliente {args.client_id} registrado; KEK escrita en {args.out} (0600). Entrégala por un canal seguro.")
    else:
        print("\n".join(reg.list_ids()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

```python
# FILE: tests/test_prov.py
import threading

import pytest
from kmssuite.common.server import make_server
from kmssuite.prov.client import KeyRejected, talk
from kmssuite.prov.registry import FileStorage, Registry
from kmssuite.prov.server import make_handler


@pytest.fixture()
def prov(tmp_path):
    reg = Registry(FileStorage(tmp_path / "registry.json"))
    kek = reg.register("c1")
    srv = make_server("127.0.0.1", 0, make_handler(reg, "hmac-sha256"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], kek, reg, tmp_path
    srv.shutdown()
    srv.server_close()


def test_sesion_completa(prov):
    port, kek, _, _ = prov
    replies, key = talk("127.0.0.1", port, "c1", kek, [b"hola", b"adios"])
    assert replies == [b"ECO: hola", b"ECO: adios"]
    assert len(key) == 32


def test_cada_sesion_tiene_clave_distinta(prov):
    port, kek, _, _ = prov
    assert talk("127.0.0.1", port, "c1", kek, [])[1] != talk("127.0.0.1", port, "c1", kek, [])[1]


def test_cliente_desconocido(prov):
    port, kek, _, _ = prov
    with pytest.raises(KeyRejected, match="desconocido"):
        talk("127.0.0.1", port, "zzz", kek, [])


def test_kek_equivocada_rechaza_por_icv(prov):
    port, _, _, _ = prov
    with pytest.raises(KeyRejected, match="ICV"):
        talk("127.0.0.1", port, "c1", b"\x07" * 32, [])


def test_registro_valida_ids_y_duplicados(prov):
    _, _, reg, tmp = prov
    with pytest.raises(ValueError):
        reg.register("c1")
    with pytest.raises(ValueError):
        reg.register("../x")
    assert reg.list_ids() == ["c1"]
    import stat
    assert stat.S_IMODE((tmp / "registry.json").stat().st_mode) == 0o600
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_prov.py 2>&1 | tail -5
# prueba manual:
export PROV_DATA_DIR=$(mktemp -d) PROV_PORT=19002
.venv/bin/python -m kmssuite.prov.registry_cli register c1 --out /tmp/c1.kek
.venv/bin/python -m kmssuite.prov.server & SP=$!; sleep 1
.venv/bin/python -m kmssuite.prov.client --host 127.0.0.1 --port 19002 --client-id c1 --kek-file /tmp/c1.kek --msg hola --msg mundo
kill $SP
```
Debe imprimir `5 passed`, luego `ECO: hola`, `ECO: mundo` y `OK: clave de sesión recibida y verificada`.

## Al terminar
Añade a `docs/API.md`:
```
prov/proto.py:    CLIENT_ID_RE ; SESSION_LABEL ; session_aad(sid, direction(b"C"|b"S"), counter)->bytes
prov/registry.py: FileStorage(path){read()->bytes|None, write(bytes)} ; Registry(storage, drbg=None){register(id)->kek, get(id)->bytes|None, list_ids()} ; storage_from_env()
prov/server.py:   make_handler(registry, prf_name, drbg=None) ; main()
prov/client.py:   class KeyRejected ; talk(host, port, client_id, kek, messages:list[bytes])->(replies, session_key) ; main(argv)->int (0 ok, 3 rechazada)
prov/registry_cli.py: main(argv)  # register ID --out F | list
```
Marca F08 `[x]` y commit `F08: servicio de provision`.
