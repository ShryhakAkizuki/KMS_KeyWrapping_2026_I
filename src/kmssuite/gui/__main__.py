"""Punto de entrada: python -m kmssuite.gui  (abre la ventana principal)."""
from __future__ import annotations

import sys


def main() -> int:
    """Arranca la GUI; devuelve el código de salida del bucle de Tk."""
    try:
        from kmssuite.gui.app import run
    except ImportError as exc:  # tkinter no disponible (p. ej. Linux sin python3-tk)
        print(f"ERROR: no se pudo iniciar la GUI: {exc}\n"
              "En Linux instala el soporte Tk (apt install python3-tk) y vuelve a intentarlo.",
              file=sys.stderr)
        return 4
    return run()


if __name__ == "__main__":
    sys.exit(main())