"""Servidor de provisión. Configuración centralizada vía common/settings.py (sección [prov])."""
from __future__ import annotations

import logging
import sys

from kmssuite.common.aead import open_sealed, seal
from kmssuite.common.drbg import HmacDrbg, get_drbg
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.keywrap import IntegrityError, wrap_key
from kmssuite.common.prf import derive
from kmssuite.common.server import serve_forever
from kmssuite.common.settings import ConfigError, load_settings
from kmssuite.prov.proto import SESSION_LABEL, session_aad
from kmssuite.prov.registry import Registry, storage_from_settings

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
        key = derive(prf_name, seed, SESSION_LABEL, client_id.encode() + sid, 32)
        wrapped = wrap_key(kek, key)
        send_msg(sock, {"type": "key", "sid": b64e(sid), "wrapped": b64e(wrapped)})
        ack = recv_msg(sock)
        if ack.get("type") != "ready":
            log.warning("cliente %s RECHAZÓ la clave (%s)", client_id, ack.get("reason"))
            return
        n_in = n_out = 0
        while True:
            msg = recv_msg(sock)
            if msg.get("type") != "msg":
                return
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
    try:
        cfg = load_settings("prov")
        logging.basicConfig(level=cfg.get("log_level", "INFO"), format="%(asctime)s %(name)s %(message)s")
        registry = Registry(storage_from_settings(cfg))
        serve_forever(
            cfg.get("bind", "127.0.0.1"),
            int(cfg.get("port", 9002)),
            make_handler(registry, cfg.get("prf_name", "hmac-sha256")),
        )
    except ConfigError as exc:
        print(f"ERROR DE CONFIGURACIÓN: {exc}", file=sys.stderr)
        sys.exit(4)


if __name__ == "__main__":
    main()
