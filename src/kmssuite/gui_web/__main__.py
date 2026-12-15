"""Punto de entrada: python -m kmssuite.gui_web  (arranca la GUI web)."""
from __future__ import annotations

import argparse
import sys


def main() -> int:
    """Arranca el servidor web; devuelve el código de salida."""
    ap = argparse.ArgumentParser(prog="kmssuite.gui_web")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    try:
        from kmssuite.gui_web.app import main as run_server
    except ImportError as exc:  # dependencias web no instaladas
        print(f"ERROR: no se pudo iniciar la GUI web: {exc}\n"
              "Instala las dependencias: pip install -e .", file=sys.stderr)
        return 4
    run_server(args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())