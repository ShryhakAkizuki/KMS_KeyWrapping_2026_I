"""Aplicación FastAPI de la GUI web (MOD-4b).

Rutas: GET / (panel), POST /kms/{put,get,rotate,list}, POST /prov/{register,list},
POST /wpa/handshake, GET /partials/* (fragmentos HTMX). Toda la lógica vive en
``kmssuite.core.service.AppServices``: aquí solo se renderiza HTML y se mapean
errores a fragmentos con acción sugerida.
"""
from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates

from kmssuite.common.keywrap import IntegrityError
from kmssuite.common.settings import ConfigError
from kmssuite.core.service import AppServices, InputError
from kmssuite.kms.client import KmsRemoteError
from kmssuite.kms.core import KmsError
from kmssuite.prov.client import KeyRejected
from kmssuite.wpa.handshake import HandshakeError

# Longitud de passphrase WPA (misma regla que deploy/deploy.sh).
PASSPHRASE_MIN = 8
PASSPHRASE_MAX = 63

_BASE = Path(__file__).parent / "templates"
_templates = Jinja2Templates(directory=str(_BASE))


def _error_fragment(exc: BaseException) -> str:
    """Convierte una excepción en un fragmento HTML de error con acción sugerida."""
    mapa: list[tuple[type, str, str]] = [
        (ConfigError, "Error de configuración", "Revisa config/kmssuite.example.toml o las variables de entorno (KMS_TOKEN, KMS_DATA_DIR...)."),
        (InputError, "Entrada inválida", "Corrige el dato indicado y vuelve a intentarlo."),
        (KeyRejected, "Clave rechazada", "La KEK no corresponde al cliente o la clave fue alterada; regístrate de nuevo."),
        (HandshakeError, "Handshake WPA2 fallido", "Verifica la passphrase y la SSID; comprueba que el AP esté en marcha."),
        (IntegrityError, "Fallo de integridad", "Los datos están alterados o corruptos; no continúes, restaura desde una copia."),
        (KmsRemoteError, "Error del servidor Mini-KMS", "Verifica host/puerto/token y que el servicio Mini-KMS esté en marcha."),
        (KmsError, "Error del Mini-KMS", "Comprueba que el id sea válido y que el objeto exista; usa 'put' primero."),
    ]
    titulo, sugerencia = "Error inesperado", "Revisa el registro para más detalles."
    for tipo, t, s in mapa:
        if isinstance(exc, tipo):
            titulo, sugerencia = t, s
            break
    return (f'<div class="error" role="alert"><strong>{html.escape(titulo)}:</strong> '
            f'{html.escape(str(exc))}<br><em>Sugerencia:</em> {html.escape(sugerencia)}</div>')


def _ok_fragment(texto: str) -> str:
    """Fragmento HTML de resultado correcto."""
    return f'<div class="ok" role="status">{html.escape(texto)}</div>'


def create_app(services: AppServices | None = None) -> FastAPI:
    """Crea la aplicación FastAPI con la fachada de servicios inyectada."""
    app = FastAPI(title="kmssuite GUI web", version="0.1.0")
    svc = services or AppServices()

    def _svc() -> AppServices:
        return svc

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        """Panel principal con las secciones de servicio."""
        return _templates.TemplateResponse(
            request, "index.html",
            {"request": request, "titulo": "kmssuite — laboratorio de claves",
             "pass_min": PASSPHRASE_MIN, "pass_max": PASSPHRASE_MAX},
        )

    # ---------- Mini-KMS ----------
    @app.post("/kms/put", response_class=HTMLResponse)
    def kms_put(request: Request, obj_id: str = Form(...), data: str = Form(...),
                overwrite: bool = Form(False)) -> HTMLResponse:
        """Cifra y guarda un objeto (contenido de texto; el binario se haría con multipart)."""
        try:
            _svc().put(obj_id, data.encode("utf-8"), overwrite=overwrite)
            return HTMLResponse(_ok_fragment(f"Objeto '{obj_id}' cifrado y guardado."))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    @app.post("/kms/get", response_class=HTMLResponse)
    def kms_get(request: Request, obj_id: str = Form(...)) -> HTMLResponse:
        """Recupera un objeto descifrado (texto)."""
        try:
            datos = _svc().get(obj_id)
            return HTMLResponse(_ok_fragment(f"Objeto '{obj_id}' descifrado ({len(datos)} B):\n{datos.decode('utf-8', errors='replace')}"))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    @app.post("/kms/rotate", response_class=HTMLResponse)
    def kms_rotate(request: Request) -> HTMLResponse:
        """Rota la KEK activa."""
        try:
            version = _svc().rotate()
            return HTMLResponse(_ok_fragment(f"KEK rotada; versión activa = {version}."))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    @app.post("/kms/list", response_class=HTMLResponse)
    def kms_list(request: Request) -> HTMLResponse:
        """Lista los objetos del almacén."""
        try:
            objetos = _svc().list_objects()
            if not objetos:
                return HTMLResponse(_ok_fragment("No hay objetos en el almacén."))
            filas = "".join(
                f"<tr><td>{html.escape(str(o['id']))}</td><td>v{o['kek_version']}</td><td>{o['size']} B</td></tr>"
                for o in objetos)
            return HTMLResponse(f'<table class="lista"><thead><tr><th>Id</th><th>KEK</th><th>Tamaño</th></tr></thead><tbody>{filas}</tbody></table>')
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    # ---------- Provisión ----------
    @app.post("/prov/register", response_class=HTMLResponse)
    def prov_register(request: Request, client_id: str = Form(...)) -> HTMLResponse:
        """Registra un cliente y devuelve su KEK (hex)."""
        try:
            kek = _svc().register_client(client_id)
            return HTMLResponse(
                _ok_fragment(f"Cliente '{client_id}' registrado. KEK (entrégala por canal seguro):\n{kek.hex()}"))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    @app.post("/prov/list", response_class=HTMLResponse)
    def prov_list(request: Request) -> HTMLResponse:
        """Lista los clientes registrados."""
        try:
            ids = _svc().list_clients()
            if not ids:
                return HTMLResponse(_ok_fragment("No hay clientes registrados."))
            return HTMLResponse(_ok_fragment("Clientes registrados: " + ", ".join(ids)))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    # ---------- WPA2 ----------
    @app.post("/wpa/handshake", response_class=HTMLResponse)
    def wpa_handshake(request: Request, passphrase: str = Form(...), ssid: str = Form("KmsLab"),
                      ap_mac: str = Form("aa:bb:cc:00:00:01"), sta_mac: str = Form("aa:bb:cc:00:00:02")) -> HTMLResponse:
        """Handshake WPA2 local (simulación) y estado de la PTK/GTK."""
        try:
            res = _svc().wpa_handshake_local(passphrase, ssid, ap_mac, sta_mac)
            return HTMLResponse(_ok_fragment(
                f"Handshake OK. PTK derivada: KCK {len(res.kck)} B, KEK {len(res.kek)} B, TK {len(res.tk)} B. "
                f"GTK instalada ({len(res.gtk)} B)."))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    @app.post("/wpa/handshake-fail", response_class=HTMLResponse)
    def wpa_handshake_fail(request: Request, passphrase: str = Form(...), ssid: str = Form("KmsLab")) -> HTMLResponse:
        """Handshake con passphrase equivocada: el AP debe rechazarla."""
        try:
            _svc().wpa_handshake_local_fail(passphrase, ssid)
            return HTMLResponse(_ok_fragment("La passphrase equivocada fue RECHAZADA, como se esperaba."))
        except Exception as exc:  # noqa: BLE001
            return HTMLResponse(_error_fragment(exc))

    # ---------- Estado / salud ----------
    @app.get("/health", response_class=PlainTextResponse)
    def health() -> str:
        """Healthcheck simple para el contenedor o monitorización."""
        return "ok"

    return app


def main(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Arranca el servidor Uvicorn (bloqueante)."""
    import uvicorn

    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()