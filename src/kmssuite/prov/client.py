"""Cliente de provisión de claves."""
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
    """La clave recibida se rechazó (ICV inválido, cliente desconocido o respuesta inesperada)."""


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
    ap.add_argument("--debug-print-key", action="store_true", help="SOLO para la demo de pcap")
    args = ap.parse_args(argv)
    try:
        # MOD-2/2.3: encoding explícito (la KEK es ASCII/hex; evita la codificación regional de Windows).
        kek = bytes.fromhex(Path(args.kek_file).read_text(encoding="ascii").strip())
    except (OSError, ValueError) as exc:
        print(f"ERROR: no se pudo leer la KEK: {exc}", file=sys.stderr)
        return 2
    try:
        replies, key = talk(args.host, args.port, args.client_id, kek, [m.encode() for m in args.msg])
    except KeyRejected as exc:
        print(f"RECHAZADA: {exc}", file=sys.stderr)
        return 3
    for reply in replies:
        print(reply.decode())
    print("OK: clave de sesión recibida y verificada")
    if args.debug_print_key:
        print("SESSION_KEY_HEX=" + key.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
