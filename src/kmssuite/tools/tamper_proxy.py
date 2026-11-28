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
