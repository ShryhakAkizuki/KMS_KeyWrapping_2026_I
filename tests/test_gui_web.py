"""Pruebas de la GUI web (MOD-4b): FastAPI + AppServices, sin servidor real.

Usan ``fastapi.testclient.TestClient`` (httpx) con una fachada inyectada
(``Settings`` explícitos), de modo que no leen ``os.environ`` ni tocan la red.
"""
import pytest
from fastapi.testclient import TestClient

from kmssuite.common.settings import Settings
from kmssuite.core.service import AppServices
from kmssuite.gui_web.app import create_app


@pytest.fixture()
def client(tmp_path):
    """Cliente de pruebas con Mini-KMS local y WPA con passphrase de prueba."""
    kms_cfg = Settings("kms", {"kms_data_dir": str(tmp_path / "kms"), "prf_name": "hmac-sha256"})
    wpa_cfg = Settings("wpa", {"wpa_passphrase": "frase-segura-123", "wpa_ssid": "KmsLab"})
    prov_cfg = Settings("prov", {"prov_data_dir": str(tmp_path / "prov"), "registry_backend": "file"})
    svc = AppServices(kms_settings=kms_cfg, wpa_settings=wpa_cfg, prov_settings=prov_cfg)
    return TestClient(create_app(svc))


def test_index_renderiza_panel(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "Mini-KMS" in r.text and "Provisión" in r.text and "WPA2" in r.text


def test_health(client):
    assert client.get("/health").text == "ok"


def test_put_get_rotate_list(client):
    r = client.post("/kms/put", data={"obj_id": "doc", "data": "contenido"})
    assert r.status_code == 200 and "cifrado y guardado" in r.text
    r = client.post("/kms/get", data={"obj_id": "doc"})
    assert "contenido" in r.text
    r = client.post("/kms/rotate")
    assert "versión activa = 2" in r.text
    r = client.post("/kms/list")
    assert "doc" in r.text and "v2" in r.text


def test_put_id_invalido_muestra_error(client):
    r = client.post("/kms/put", data={"obj_id": "../malo", "data": "x"})
    assert r.status_code == 200
    assert "id inválido" in r.text and "Sugerencia" in r.text


def test_get_inexistente_muestra_error(client):
    r = client.post("/kms/get", data={"obj_id": "no-existe"})
    assert "objeto inexistente" in r.text


def test_prov_register_y_list(client):
    r = client.post("/prov/register", data={"client_id": "c1"})
    assert r.status_code == 200 and "registrado" in r.text
    assert "KEK" in r.text
    r = client.post("/prov/list")
    assert "c1" in r.text


def test_prov_register_duplicado_muestra_error(client):
    client.post("/prov/register", data={"client_id": "c1"})
    r = client.post("/prov/register", data={"client_id": "c1"})
    assert "ya está registrado" in r.text


def test_wpa_handshake_ok(client):
    r = client.post("/wpa/handshake", data={"passphrase": "frase-segura-123", "ssid": "KmsLab"})
    assert r.status_code == 200 and "Handshake OK" in r.text


def test_wpa_handshake_passphrase_mala_falla(client):
    r = client.post("/wpa/handshake-fail", data={"passphrase": "frase-equivoca-999"})
    assert "RECHAZADA" in r.text


def test_wpa_mac_invalida_muestra_error(client):
    r = client.post("/wpa/handshake", data={"passphrase": "frase-segura-123", "ap_mac": "no-es-mac"})
    assert "MAC inválida" in r.text