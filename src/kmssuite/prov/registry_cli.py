"""Administración del registro de clientes de provisión."""
from __future__ import annotations

import argparse
import os
import sys

from kmssuite.common.settings import ConfigError, load_settings
from kmssuite.core.service import AppServices
from kmssuite.prov.registry import Registry, storage_from_settings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    register = sub.add_parser("register")
    register.add_argument("client_id")
    register.add_argument("--out", required=True)
    sub.add_parser("list")
    args = ap.parse_args(argv)
    try:
        registry = Registry(storage_from_settings(load_settings("prov")))
    except ConfigError as exc:
        print(f"ERROR DE CONFIGURACIÓN: {exc}", file=sys.stderr)
        return 4
    if args.cmd == "register":
        try:
            kek = registry.register(args.client_id)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        # MOD-2/2.3: encoding explícito; solo se escribe ASCII (hex), igual en todos los SO.
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(kek.hex() + "\n")
        print(f"cliente {args.client_id} registrado; KEK escrita en {args.out} (0600). Entrégala por un canal seguro.")
    else:
        print("\n".join(registry.list_ids()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
