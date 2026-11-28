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
