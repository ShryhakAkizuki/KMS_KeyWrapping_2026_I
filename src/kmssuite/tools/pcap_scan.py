"""Busca una clave de sesión en una captura de laboratorio."""
from __future__ import annotations

import argparse
import base64
from pathlib import Path


def key_leaks(data: bytes, key: bytes) -> list[str]:
    if len(key) != 32:
        raise ValueError("la clave de sesión debe medir 32 bytes")
    found = []
    if key in data:
        found.append("binario")
    if key.hex().encode() in data.lower():
        found.append("hex")
    if base64.b64encode(key) in data:
        found.append("base64")
    return found


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("hexkey")
    args = ap.parse_args()
    try:
        data = Path(args.file).read_bytes()
        key = bytes.fromhex(args.hexkey)
        leaks = key_leaks(data, key)
    except (OSError, ValueError) as exc:
        ap.error(str(exc))
    if leaks:
        print(f"¡LA CLAVE APARECE EN CLARO! formas: {leaks}")
        return 1
    print(f"OK: la clave de sesión no aparece en la captura ({len(data)} bytes analizados)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
