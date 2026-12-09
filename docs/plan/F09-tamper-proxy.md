# F09 — Proxy atacante y demo de alteración

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, firmas de `docs/API.md`. **Prerrequisitos:** F05, F08.
**Objetivo:** demostrar con evidencia que (a) un espía solo ve la clave **envuelta** y (b) cualquier alteración en tránsito es **rechazada** por el ICV.

## Herramientas
- `tamper_proxy`: se interpone entre cliente y servidor de provisión. Modos: `log` (solo imprime un resumen), `pass` (reenvía sin tocar), `flip` (invierte 1 bit del campo `wrapped` del mensaje `key`).
- `pcap_scan`: dado un `.pcap` y la clave de sesión en hex (la imprime el cliente con `--debug-print-key`), comprueba que la clave **no** aparece en claro (ni en binario, ni en hex, ni en base64).

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/tools/tamper_proxy.py
"""Proxy 'atacante'. Uso: python -m kmssuite.tools.tamper_proxy --listen 9102 --target HOST:9002 --mode flip"""
from __future__ import annotations

import argparse
import json
import logging
import socket
import threading

from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.server import make_server


def summarize(msg: dict) -> str:
    short = {k: (v[:20] + "…" if isinstance(v, str) and len(v) > 24 else v) for k, v in msg.items()}
    return json.dumps(short, ensure_ascii=False)


def tamper(msg: dict, mode: str) -> dict:
    if mode == "flip" and msg.get("type") == "key":
        raw = bytearray(b64d(msg["wrapped"]))
        raw[len(raw) // 2] ^= 0x01
        return {**msg, "wrapped": b64e(bytes(raw))}
    return msg


def pump(src: socket.socket, dst: socket.socket, mode: str, tag: str) -> None:
    try:
        while True:
            msg = recv_msg(src)
            print(f"[{tag}] {summarize(msg)}", flush=True)
            out = tamper(msg, mode) if tag == "S->C" else msg
            if out is not msg:
                print(f"[{tag}] *** ALTERADO por el atacante ***", flush=True)
            send_msg(dst, out)
    except (ConnectionError, OSError, ValueError):
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def make_handle(target: tuple[str, int], mode: str):
    def handle(client_sock, addr):
        with socket.create_connection(target, timeout=10) as upstream:
            upstream.settimeout(30)
            t = threading.Thread(target=pump, args=(client_sock, upstream, mode, "C->S"), daemon=True)
            t.start()
            pump(upstream, client_sock, mode, "S->C")
            t.join(timeout=5)

    return handle


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=9102)
    ap.add_argument("--target", required=True, help="HOST:PUERTO del servidor real")
    ap.add_argument("--mode", choices=["log", "pass", "flip"], default="log")
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    logging.basicConfig(level="INFO")
    with make_server("0.0.0.0", args.listen, make_handle((host, int(port)), args.mode)) as srv:
        print(f"proxy {args.mode} escuchando en :{args.listen} → {host}:{port}", flush=True)
        srv.serve_forever()


if __name__ == "__main__":
    main()
```

```python
# FILE: src/kmssuite/tools/pcap_scan.py
"""Busca una clave (hex) dentro de un archivo de captura. Uso: python -m kmssuite.tools.pcap_scan FILE HEXKEY"""
from __future__ import annotations

import base64
import sys
from pathlib import Path


def key_leaks(data: bytes, key: bytes) -> list[str]:
    found = []
    if key in data:
        found.append("binario")
    if key.hex().encode() in data.lower():
        found.append("hex")
    if base64.b64encode(key) in data:
        found.append("base64")
    return found


def main() -> int:
    data = Path(sys.argv[1]).read_bytes()
    key = bytes.fromhex(sys.argv[2])
    leaks = key_leaks(data, key)
    if leaks:
        print(f"¡LA CLAVE APARECE EN CLARO! formas: {leaks}")
        return 1
    print(f"OK: la clave de sesión no aparece en la captura ({len(data)} bytes analizados)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

```python
# FILE: tests/test_tamper.py
import base64
import threading

import pytest
from kmssuite.common.server import make_server
from kmssuite.prov.client import KeyRejected, talk
from kmssuite.prov.registry import FileStorage, Registry
from kmssuite.prov.server import make_handler
from kmssuite.tools.pcap_scan import key_leaks
from kmssuite.tools.tamper_proxy import make_handle


def _start(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture()
def stack(tmp_path):
    reg = Registry(FileStorage(tmp_path / "r.json"))
    kek = reg.register("c1")
    real = _start(make_server("127.0.0.1", 0, make_handler(reg, "hmac-sha256")))
    target = ("127.0.0.1", real.server_address[1])
    proxies = []

    def proxy(mode):
        p = _start(make_server("127.0.0.1", 0, make_handle(target, mode)))
        proxies.append(p)
        return p.server_address[1]

    yield kek, proxy
    for s in [real, *proxies]:
        s.shutdown()
        s.server_close()


def test_proxy_pass_no_rompe_nada(stack):
    kek, proxy = stack
    replies, _ = talk("127.0.0.1", proxy("pass"), "c1", kek, [b"hola"])
    assert replies == [b"ECO: hola"]


def test_alteracion_en_transito_es_rechazada(stack):
    kek, proxy = stack
    with pytest.raises(KeyRejected, match="ICV"):
        talk("127.0.0.1", proxy("flip"), "c1", kek, [b"hola"])


def test_pcap_scan_detecta_fugas():
    key = bytes(range(32))
    assert key_leaks(b"xx" + key + b"yy", key) == ["binario"]
    assert key_leaks(base64.b64encode(key), key) == ["base64"]
    assert key_leaks(key.hex().encode(), key) == ["hex"]
    assert key_leaks(b"nada que ver", key) == []
```

## Verificación automática
```bash
.venv/bin/python -m pytest tests/test_tamper.py 2>&1 | tail -5
```
Debe terminar con `3 passed`.

## Demo manual en una sola máquina (para entender qué verá F15 entre máquinas)
```bash
export PROV_DATA_DIR=$(mktemp -d) PROV_PORT=19002
.venv/bin/python -m kmssuite.prov.registry_cli register c1 --out /tmp/c1.kek
.venv/bin/python -m kmssuite.prov.server & P1=$!
.venv/bin/python -m kmssuite.tools.tamper_proxy --listen 19102 --target 127.0.0.1:19002 --mode flip & P2=$!
sleep 1
.venv/bin/python -m kmssuite.prov.client --host 127.0.0.1 --port 19102 --client-id c1 --kek-file /tmp/c1.kek --msg hola; echo "código de salida: $?"
kill $P1 $P2
```
Debe imprimir `*** ALTERADO por el atacante ***`, `RECHAZADA: ICV inválido...` y `código de salida: 3`.

## Al terminar
Añade a `docs/API.md`:
```
tools/tamper_proxy.py: make_handle((host,port), mode)->handle ; tamper(msg, mode)->dict ; main()   # modos log|pass|flip
tools/pcap_scan.py:    key_leaks(data:bytes, key:bytes)->list[str] ; main()   # python -m kmssuite.tools.pcap_scan FILE HEXKEY
```
Marca F09 `[x]` y commit `F09: proxy atacante y pcap_scan`.
