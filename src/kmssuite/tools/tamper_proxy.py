"""Proxy de laboratorio para observar y alterar mensajes de provisión."""
from __future__ import annotations

import argparse
import json
import logging
import socket
import threading

from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.server import make_server

log = logging.getLogger("kmssuite.tools.tamper_proxy")


def summarize(msg: dict) -> str:
    short = {key: (value[:20] + "…" if isinstance(value, str) and len(value) > 24 else value)
             for key, value in msg.items()}
    return json.dumps(short, ensure_ascii=False)


def tamper(msg: dict, mode: str) -> dict:
    if mode == "flip" and msg.get("type") == "key":
        raw = bytearray(b64d(msg["wrapped"]))
        if not raw:
            raise ValueError("mensaje de clave envuelta vacío")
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
                print(f"[{tag}] *** ALTERADO por el proxy de laboratorio ***", flush=True)
            send_msg(dst, out)
    except (ConnectionError, OSError, ValueError):
        log.debug("canal %s cerrado", tag, exc_info=True)
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def make_handle(target: tuple[str, int], mode: str):
    if mode not in ("log", "pass", "flip"):
        raise ValueError(f"modo desconocido: {mode}")

    def handle(client_sock, _addr):
        with socket.create_connection(target, timeout=10) as upstream:
            upstream.settimeout(30)
            client_to_server = threading.Thread(
                target=pump, args=(client_sock, upstream, mode, "C->S"), daemon=True
            )
            client_to_server.start()
            pump(upstream, client_sock, mode, "S->C")
            client_to_server.join(timeout=5)

    return handle


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=9102)
    ap.add_argument("--target", required=True, help="HOST:PUERTO del servidor de provisión de laboratorio")
    ap.add_argument("--mode", choices=["log", "pass", "flip"], default="log")
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    logging.basicConfig(level="INFO")
    with make_server("0.0.0.0", args.listen, make_handle((host, int(port)), args.mode)) as server:
        print(f"proxy {args.mode} escuchando en :{args.listen} -> {host}:{port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
