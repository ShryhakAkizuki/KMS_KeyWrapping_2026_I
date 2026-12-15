"""GUI web de kmssuite (MOD-4b): FastAPI + Jinja2 + HTMX.

Sustituye a la GUI Tkinter de MOD-4. Consume la misma fachada
``kmssuite.core.service.AppServices`` que la CLI: ninguna regla de negocio
duplicada. El servidor renderiza HTML y HTMX hace las interacciones sin JS
personalizado.
"""
from kmssuite.gui_web.app import create_app, main

__all__ = ["create_app", "main"]