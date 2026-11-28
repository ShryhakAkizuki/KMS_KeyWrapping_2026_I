"""AP (autenticador). Variables: WPA_PASSPHRASE, WPA_SSID, WPA_AP_MAC, WPA_STA_MAC, WPA_PORT, WPA_BIND, WPA_PRF."""
from __future__ import annotations

import logging

from kmssuite.common.config import env, env_int
from kmssuite.common.server import serve_forever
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
    logging.basicConfig(level=env("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(message)s")
    pmk = derive_pmk(env("WPA_PASSPHRASE", required=True), env("WPA_SSID", "KmsLab"))
    aa = mac_bytes(env("WPA_AP_MAC", "aa:bb:cc:00:00:01"))
    spa = mac_bytes(env("WPA_STA_MAC", "aa:bb:cc:00:00:02"))
    serve_forever(env("WPA_BIND", "0.0.0.0"), env_int("WPA_PORT", 9003),
                  make_handler(pmk, aa, spa, env("WPA_PRF", "hmac-sha1")))


if __name__ == "__main__":
    main()
