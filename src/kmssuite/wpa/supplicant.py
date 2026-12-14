"""Cliente (suplicante). Uso: python -m kmssuite.wpa.supplicant --host H  (configuración de la sección [wpa])"""
from __future__ import annotations

import argparse
import socket
import sys

from kmssuite.common.settings import ConfigError, load_settings
from kmssuite.wpa.handshake import HandshakeError, derive_pmk, mac_bytes, run_supplicant


def main(argv: list[str] | None = None) -> int:
    try:
        cfg = load_settings("wpa")
    except ConfigError as exc:
        print(f"ERROR DE CONFIGURACIÓN: {exc}", file=sys.stderr)
        return 4
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=cfg.get("host", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(cfg.get("port", 9003)))
    args = ap.parse_args(argv)
    pmk = derive_pmk(str(cfg.require("wpa_passphrase")), cfg.get("wpa_ssid", "KmsLab"))
    aa = mac_bytes(cfg.get("wpa_ap_mac", "aa:bb:cc:00:00:01"))
    spa = mac_bytes(cfg.get("wpa_sta_mac", "aa:bb:cc:00:00:02"))
    try:
        with socket.create_connection((args.host, args.port), timeout=10) as sock:
            res = run_supplicant(sock, pmk, aa, spa, cfg.get("prf_name", "hmac-sha1"))
    except (HandshakeError, ConnectionError, OSError) as exc:
        print(f"HANDSHAKE FALLIDO: {exc}", file=sys.stderr)
        return 3
    print(f"HANDSHAKE OK: PTK derivada (KCK/KEK/TK), GTK instalada ({len(res.gtk)} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
