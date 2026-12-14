"""AP (autenticador). Configuración centralizada vía common/settings.py (sección [wpa])."""
from __future__ import annotations

import logging
import sys

from kmssuite.common.server import serve_forever
from kmssuite.common.settings import ConfigError, load_settings
from kmssuite.wpa.handshake import HandshakeError, derive_pmk, mac_bytes, run_authenticator

log = logging.getLogger("kmssuite.wpa.ap")


def make_handler(pmk: bytes, aa: bytes, spa: bytes, prf_name: str):
    def handle(sock, addr):
        try:
            res = run_authenticator(sock, pmk, aa, spa, prf_name)
        except HandshakeError as exc:
            log.warning("handshake con %s FALLÓ: %s", addr, exc)
            return
        log.info("handshake con %s OK: PTK y GTK instaladas (GTK %d B)", addr, len(res.gtk))

    return handle


def main() -> None:
    try:
        cfg = load_settings("wpa")
        logging.basicConfig(level=cfg.get("log_level", "INFO"), format="%(asctime)s %(name)s %(message)s")
        pmk = derive_pmk(str(cfg.require("wpa_passphrase")), cfg.get("wpa_ssid", "KmsLab"))
        aa = mac_bytes(cfg.get("wpa_ap_mac", "aa:bb:cc:00:00:01"))
        spa = mac_bytes(cfg.get("wpa_sta_mac", "aa:bb:cc:00:00:02"))
        serve_forever(cfg.get("bind", "127.0.0.1"), int(cfg.get("port", 9003)),
                      make_handler(pmk, aa, spa, cfg.get("prf_name", "hmac-sha1")))
    except ConfigError as exc:
        print(f"ERROR DE CONFIGURACIÓN: {exc}", file=sys.stderr)
        sys.exit(4)


if __name__ == "__main__":
    main()
