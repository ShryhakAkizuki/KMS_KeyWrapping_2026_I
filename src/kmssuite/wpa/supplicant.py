"""Cliente (suplicante). Uso: python -m kmssuite.wpa.supplicant --host H  (mismas variables WPA_* que el AP)"""
from __future__ import annotations

import argparse
import socket
import sys

from kmssuite.common.config import env, env_int
from kmssuite.wpa.handshake import HandshakeError, derive_pmk, mac_bytes, run_supplicant


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=env("WPA_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=env_int("WPA_PORT", 9003))
    args = ap.parse_args(argv)
    pmk = derive_pmk(env("WPA_PASSPHRASE", required=True), env("WPA_SSID", "KmsLab"))
    aa = mac_bytes(env("WPA_AP_MAC", "aa:bb:cc:00:00:01"))
    spa = mac_bytes(env("WPA_STA_MAC", "aa:bb:cc:00:00:02"))
    try:
        with socket.create_connection((args.host, args.port), timeout=10) as sock:
            res = run_supplicant(sock, pmk, aa, spa, env("WPA_PRF", "hmac-sha1"))
    except (HandshakeError, ConnectionError, OSError) as exc:
        print(f"HANDSHAKE FALLIDO: {exc}", file=sys.stderr)
        return 3
    print(f"HANDSHAKE OK: PTK derivada (KCK/KEK/TK), GTK instalada ({len(res.gtk)} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
