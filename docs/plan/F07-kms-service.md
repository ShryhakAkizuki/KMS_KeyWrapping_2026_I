# F07 — Mini-KMS: servicio TCP, cliente y CLI

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, firmas de `docs/API.md`. **Prerrequisitos:** F05, F06.
**Objetivo:** exponer `MiniKms` por red (puerto 9001) con token de autenticación mínima, un cliente Python y una CLI.

## Protocolo (una petición y una respuesta por conexión)
Petición: `{"token": "...", "op": "put|get|rotate|list|status", "id": "...", "data": "<b64>", "overwrite": false}`
Respuesta: `{"ok": true, ...}` o `{"ok": false, "error": "texto corto"}`. Los fallos de integridad responden solo `"integridad"` (sin detalles) y se registran en el log del servidor. La KEK **nunca** viaja por la red.

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/kms/server.py
"""Servicio Mini-KMS por TCP. Variables: KMS_DATA_DIR, KMS_TOKEN, KMS_PORT, KMS_BIND, PRF_NAME."""
from __future__ import annotations

import hmac
import logging

from kmssuite.common.config import env, env_int
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.keywrap import IntegrityError
from kmssuite.common.server import serve_forever
from kmssuite.kms.core import KmsError, MiniKms

log = logging.getLogger("kmssuite.kms")


def make_handler(kms: MiniKms, token: str):
    def handle(sock, addr):
        req = recv_msg(sock)
        if not hmac.compare_digest(str(req.get("token", "")).encode(), token.encode()):
            log.warning("token inválido desde %s", addr)
            send_msg(sock, {"ok": False, "error": "no autorizado"})
            return
        op = req.get("op")
        try:
            if op == "put":
                kms.put(req["id"], b64d(req["data"]), overwrite=bool(req.get("overwrite")))
                send_msg(sock, {"ok": True, "id": req["id"]})
            elif op == "get":
                send_msg(sock, {"ok": True, "data": b64e(kms.get(req["id"]))})
            elif op == "rotate":
                send_msg(sock, {"ok": True, "active_version": kms.rotate()})
            elif op == "list":
                send_msg(sock, {"ok": True, "objects": kms.list_objects()})
            elif op == "status":
                send_msg(sock, {"ok": True, **kms.status()})
            else:
                send_msg(sock, {"ok": False, "error": "operación desconocida"})
        except KmsError as exc:
            send_msg(sock, {"ok": False, "error": str(exc)})
        except IntegrityError:
            log.warning("FALLO DE INTEGRIDAD en id=%s", req.get("id"))
            send_msg(sock, {"ok": False, "error": "integridad"})
        except (KeyError, ValueError):
            send_msg(sock, {"ok": False, "error": "petición inválida"})

    return handle


def main() -> None:
    logging.basicConfig(level=env("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(message)s")
    kms = MiniKms(env("KMS_DATA_DIR", required=True), prf_name=env("PRF_NAME", "hmac-sha256"))
    token = env("KMS_TOKEN", required=True)
    serve_forever(env("KMS_BIND", "0.0.0.0"), env_int("KMS_PORT", 9001), make_handler(kms, token))


if __name__ == "__main__":
    main()
```

```python
# FILE: src/kmssuite/kms/client.py
"""Cliente del Mini-KMS."""
from __future__ import annotations

import socket

from kmssuite.common.config import env, env_int
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg


class KmsRemoteError(Exception):
    """El servidor respondió ok=false."""


class KmsClient:
    def __init__(self, host: str, port: int, token: str, timeout: float = 30.0):
        self.host, self.port, self.token, self.timeout = host, port, token, timeout

    @classmethod
    def from_env(cls) -> "KmsClient":
        return cls(env("KMS_HOST", "127.0.0.1"), env_int("KMS_PORT", 9001), env("KMS_TOKEN", required=True))

    def _call(self, req: dict) -> dict:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            send_msg(sock, {**req, "token": self.token})
            resp = recv_msg(sock)
        if not resp.get("ok"):
            raise KmsRemoteError(resp.get("error", "error desconocido"))
        return resp

    def put(self, obj_id: str, data: bytes, overwrite: bool = False) -> str:
        return self._call({"op": "put", "id": obj_id, "data": b64e(data), "overwrite": overwrite})["id"]

    def get(self, obj_id: str) -> bytes:
        return b64d(self._call({"op": "get", "id": obj_id})["data"])

    def rotate(self) -> int:
        return self._call({"op": "rotate"})["active_version"]

    def list(self) -> list[dict]:
        return self._call({"op": "list"})["objects"]

    def status(self) -> dict:
        resp = self._call({"op": "status"})
        return {k: v for k, v in resp.items() if k != "ok"}
```

```python
# FILE: src/kmssuite/kms/cli.py
"""CLI: python -m kmssuite.kms.cli {put NAME FILE | get NAME OUT | rotate | list | status}"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from kmssuite.kms.client import KmsClient, KmsRemoteError


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kms")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("put"); p.add_argument("name"); p.add_argument("file"); p.add_argument("--overwrite", action="store_true")
    g = sub.add_parser("get"); g.add_argument("name"); g.add_argument("out")
    sub.add_parser("rotate"); sub.add_parser("list"); sub.add_parser("status")
    args = ap.parse_args(argv)
    client = KmsClient.from_env()
    try:
        if args.cmd == "put":
            client.put(args.name, Path(args.file).read_bytes(), overwrite=args.overwrite)
            print(f"cifrado y guardado: {args.name}")
        elif args.cmd == "get":
            Path(args.out).write_bytes(client.get(args.name))
            print(f"descifrado en: {args.out}")
        elif args.cmd == "rotate":
            print(f"KEK rotada; versión activa = {client.rotate()}")
        elif args.cmd == "list":
            for o in client.list():
                print(f"{o['id']}\tkek=v{o['kek_version']}\t{o['size']} B")
        else:
            print(client.status())
    except KmsRemoteError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

```python
# FILE: tests/test_kms_service.py
import threading

import pytest
from kmssuite.common.server import make_server
from kmssuite.kms.client import KmsClient, KmsRemoteError
from kmssuite.kms.core import MiniKms
from kmssuite.kms.server import make_handler


@pytest.fixture()
def service(tmp_path):
    kms = MiniKms(tmp_path)
    srv = make_server("127.0.0.1", 0, make_handler(kms, "tok123"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield KmsClient("127.0.0.1", srv.server_address[1], "tok123", timeout=5), tmp_path
    srv.shutdown()
    srv.server_close()


def test_put_get_list_status(service):
    c, _ = service
    c.put("doc", b"contenido")
    assert c.get("doc") == b"contenido"
    assert c.list()[0]["id"] == "doc"
    assert c.status()["active_version"] == 1


def test_rotacion_por_red(service):
    c, _ = service
    c.put("doc", b"x")
    assert c.rotate() == 2
    assert c.get("doc") == b"x"
    assert c.list()[0]["kek_version"] == 2


def test_token_incorrecto(service):
    c, _ = service
    bad = KmsClient(c.host, c.port, "otro", timeout=5)
    with pytest.raises(KmsRemoteError, match="no autorizado"):
        bad.status()


def test_errores_de_uso(service):
    c, _ = service
    with pytest.raises(KmsRemoteError):
        c.get("no-existe")
    with pytest.raises(KmsRemoteError):
        c.put("../malo", b"x")


def test_integridad_no_filtra_detalles(service):
    c, tmp = service
    c.put("doc", b"x" * 50)
    p = tmp / "objects" / "doc.bin"
    raw = bytearray(p.read_bytes()); raw[15] ^= 1; p.write_bytes(bytes(raw))
    with pytest.raises(KmsRemoteError, match="^integridad$"):
        c.get("doc")
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_kms_service.py 2>&1 | tail -5
# prueba manual con el servidor real en segundo plano:
export KMS_DATA_DIR=$(mktemp -d) KMS_TOKEN=t0k KMS_PORT=19001 KMS_HOST=127.0.0.1
.venv/bin/python -m kmssuite.kms.server & SP=$!; sleep 1
echo "hola mundo" > /tmp/in.txt
.venv/bin/python -m kmssuite.kms.cli put in.txt /tmp/in.txt
.venv/bin/python -m kmssuite.kms.cli rotate
.venv/bin/python -m kmssuite.kms.cli get in.txt /tmp/out.txt && diff /tmp/in.txt /tmp/out.txt && echo IGUAL
kill $SP
```
Debe imprimir `5 passed` e `IGUAL`.

## Al terminar
Añade a `docs/API.md`:
```
kms/server.py: make_handler(kms, token)->handle(sock, addr) ; main()   # python -m kmssuite.kms.server
kms/client.py: class KmsRemoteError ; class KmsClient(host, port, token, timeout=30) con .put/.get/.rotate/.list/.status ; KmsClient.from_env()
kms/cli.py:    main(argv=None)->int   # python -m kmssuite.kms.cli put|get|rotate|list|status
```
Marca F07 `[x]` y commit `F07: servicio kms`.
