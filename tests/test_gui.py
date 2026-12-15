"""Pruebas de la GUI y la capa de aplicación (MOD-4): no requieren pantalla.

La fachada ``AppServices`` se prueba con Settings explícitos; la ventana Tk se
construye y destruye sin mostrarla (verificación de que la GUI importa y arma
sus pestañas sin romper la suite en CI sin display).
"""
import threading

import pytest

from kmssuite.common.settings import Settings
from kmssuite.common.server import make_server
from kmssuite.core.service import (AppServices, InputError, validate_client_id,
                                   validate_mac, validate_obj_id, validate_passphrase)
from kmssuite.kms.client import KmsClient
from kmssuite.kms.core import MiniKms
from kmssuite.kms.server import make_handler
from kmssuite.wpa.handshake import HandshakeError


def _tk_disponible() -> bool:
    try:
        import tkinter  # noqa: F401
        return True
    except ImportError:
        return False


# ---------- validaciones reutilizadas de la fachada ----------
def test_validate_obj_id_reutiliza_id_re():
    assert validate_obj_id("obj_1") == "obj_1"
    with pytest.raises(InputError):
        validate_obj_id("../malo")


def test_validate_client_id_reutiliza_client_id_re():
    assert validate_client_id("c1") == "c1"
    with pytest.raises(InputError):
        validate_client_id("")


def test_validate_passphrase_8_a_63():
    validate_passphrase("x" * 8)
    validate_passphrase("x" * 63)
    with pytest.raises(InputError):
        validate_passphrase("corta")
    with pytest.raises(InputError):
        validate_passphrase("x" * 64)


def test_validate_mac():
    assert validate_mac("aa:bb:cc:dd:ee:ff") == bytes.fromhex("aabbccddeeff")
    with pytest.raises(InputError):
        validate_mac("aa-bb-cc-dd-ee-ff")


# ---------- AppServices con Settings explícitos (sin entorno) ----------
def test_appservices_put_get_rotate_local(tmp_path):
    cfg = Settings("kms", {"kms_data_dir": str(tmp_path), "prf_name": "hmac-sha256"})
    s = AppServices(kms_settings=cfg)
    s.put("doc", b"contenido")
    assert s.get("doc") == b"contenido"
    assert s.rotate() == 2
    assert s.get("doc") == b"contenido"
    assert s.status()["active_version"] == 2
    assert [o["id"] for o in s.list_objects()] == ["doc"]


def test_appservices_kms_remoto_si_hay_host(tmp_path):
    """Con host configurado, kms() devuelve KmsClient (no MiniKms local)."""
    from kmssuite.kms.client import KmsClient as KC
    cfg = Settings("kms", {"host": "127.0.0.1", "port": 19001, "kms_token": "t"})
    assert isinstance(AppServices(kms_settings=cfg).kms(), KC)


def test_appservices_registry_file_y_envelope(tmp_path):
    prov_file = Settings("prov", {"prov_data_dir": str(tmp_path / "f"), "registry_backend": "file"})
    reg = AppServices(prov_settings=prov_file).registry()
    kek = reg.register("c1")
    assert reg.get("c1") == kek
    assert reg.list_ids() == ["c1"]
    prov_env = Settings("prov", {"prov_data_dir": str(tmp_path / "e"), "registry_backend": "envelope"})
    reg2 = AppServices(prov_settings=prov_env).registry()
    assert reg2.list_ids() == []


def test_appservices_no_le_os_environ(tmp_path, monkeypatch):
    """La fachada no lee os.environ: un Settings explícito manda aunque el entorno apunte a otro sitio."""
    monkeypatch.setenv("KMS_DATA_DIR", str(tmp_path / "otro"))
    cfg = Settings("kms", {"kms_data_dir": str(tmp_path / "aqui"), "prf_name": "hmac-sha256"})
    s = AppServices(kms_settings=cfg)
    s.put("doc", b"x")
    assert (tmp_path / "aqui" / "state.json").exists()
    assert not (tmp_path / "otro").exists()


def test_appservices_wpa_local_ok():
    cfg = Settings("wpa", {"wpa_passphrase": "frase-segura-123", "wpa_ssid": "KmsLab"})
    res = AppServices(wpa_settings=cfg).wpa_handshake_local()
    assert len(res.kck) == 16 and len(res.kek) == 16 and len(res.tk) == 16
    assert len(res.gtk) == 16


def test_appservices_wpa_local_passphrase_mala_falla():
    """El AP rechaza la passphrase equivocada: wpa_handshake_local_fail retorna None sin excepción."""
    cfg = Settings("wpa", {"wpa_passphrase": "frase-segura-123", "wpa_ssid": "KmsLab"})
    s = AppServices(wpa_settings=cfg)
    # El AP cierra la conexión al validar el MIC del msg2 (o lanza HandshakeError);
    # la fachada lo traduce a un rechazo silencioso (None) para la GUI.
    assert s.wpa_handshake_local_fail("frase-equivoca-999") is None


def test_appservices_wpa_mac_invalida():
    cfg = Settings("wpa", {"wpa_passphrase": "frase-segura-123"})
    with pytest.raises(InputError):
        AppServices(wpa_settings=cfg).wpa_handshake_local(ap_mac="no-es-mac")


# ---------- GUI: construcción sin pantalla ----------
@pytest.mark.skipif(not _tk_disponible(), reason="tkinter no disponible en este entorno")
def test_gui_construye_pestanas():
    from kmssuite.gui.app import App
    app = App(AppServices(kms_settings=Settings("kms", {"kms_data_dir": "."})))
    try:
        textos = [app.notebook.tab(i, "text") for i in range(len(app.notebook.tabs()))]
        assert len(textos) == 5
        app.update()
    finally:
        # Limpia el widget antes de destruir la ventana (evita warnings de
        # finalización de Tk fuera del hilo principal en Python 3.13+).
        for widget in app.winfo_children():
            widget.destroy()
        app.destroy()