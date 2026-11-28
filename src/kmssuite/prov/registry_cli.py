"""Administración del registro: python -m kmssuite.prov.registry_cli register c1 --out c1.kek | list"""
from __future__ import annotations

import argparse
import os
import sys

from kmssuite.prov.registry import Registry, storage_from_env


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register"); r.add_argument("client_id"); r.add_argument("--out", required=True)
    sub.add_parser("list")
    args = ap.parse_args(argv)
    reg = Registry(storage_from_env())
    if args.cmd == "register":
        try:
            kek = reg.register(args.client_id)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(kek.hex() + "\n")
        print(f"cliente {args.client_id} registrado; KEK escrita en {args.out} (0600). Entrégala por un canal seguro.")
    else:
        print("\n".join(reg.list_ids()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
