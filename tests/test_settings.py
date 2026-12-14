"""Pruebas de la configuración centralizada (MOD-1)."""
import os
import tomllib
from pathlib import Path

import pytest

from kmssuite.common.settings import (
    ConfigError,
    DEFAULTS,
    Settings,
    load_settings,
)

PREFIXES = ("KMS_", "PROV_", "WPA_")


@pytest.fixture(autouse=True)
def entorno_limpio(monkeypatch, tmp_path):
    """Aísla las pruebas: sin archivo accidental y con el entorno de kmssuite vacío."""
    monkeypatch.chdir(tmp_path)
    for name in ("KMSSUITE_CONFIG", "LOG_LEVEL", "PRF_NAME", "REGISTRY_BACKEND"):
        monkeypatch.delenv(name, raising=False)
    for key in list(os.environ):
        if key.startswith(PREFIXES):
            monkeypatch.delenv(key, raising=False)


def escribir_toml(tmp_path, contenido: str) -> Path:
    ruta = tmp_path / "kmssuite.toml"
    ruta.write_text(contenido, encoding="utf-8")
    return ruta


# --- Precedencia: defaults < TOML < variables de entorno -------------------


def test_default_seguro_de_bind():
    cfg = load_settings("kms")
    assert cfg.get("bind") == "127.0.0.1"
    assert cfg.get("log_level") == "INFO"
    assert cfg.get("prf_name") == "hmac-sha256"
    assert cfg.get("client_timeout") == 30.0
    assert cfg.get("port") == 9001


def test_archivo_gana_al_default(tmp_path):
    escribir_toml(tmp_path, '[kms]\nkms_data_dir = "datos"\nport = 1234\n')
    cfg = load_settings("kms")
    assert cfg.get("port") == 1234
    assert cfg.get("kms_data_dir") == str((tmp_path / "datos").resolve())


def test_variable_de_entorno_gana_al_archivo(tmp_path, monkeypatch):
    escribir_toml(tmp_path, '[kms]\nkms_data_dir = "datos"\nport = 1234\n')
    monkeypatch.setenv("KMS_PORT", "4321")
    cfg = load_settings("kms")
    assert cfg.get("port") == 4321


def test_compatibilidad_con_variables_historicas(monkeypatch):
    monkeypatch.setenv("KMS_DATA_DIR", "/var/lib/kmssuite/kms")
    monkeypatch.setenv("KMS_TOKEN", "tok")
    monkeypatch.setenv("KMS_BIND", "0.0.0.0")
    monkeypatch.setenv("PRF_NAME", "hkdf-sha256")
    cfg = load_settings("kms")
    assert cfg.get("kms_data_dir") == "/var/lib/kmssuite/kms"
    assert cfg.get("bind") == "0.0.0.0"
    assert cfg.get("prf_name") == "hkdf-sha256"


def test_variables_historicas_de_provision_y_wpa(monkeypatch):
    monkeypatch.setenv("PROV_DATA_DIR", "/var/lib/kmssuite/prov")
    monkeypatch.setenv("REGISTRY_BACKEND", "envelope")
    prov = load_settings("prov")
    assert prov.get("registry_backend") == "envelope"
    assert prov.get("prf_name") == "hmac-sha256"
    monkeypatch.setenv("WPA_PASSPHRASE", "frase-larga-8")
    monkeypatch.setenv("WPA_PRF", "hmac-sha1")
    wpa = load_settings("wpa")
    assert wpa.get("prf_name") == "hmac-sha1"
    # WPA_PASSPHRASE se resuelve también bajo la clave genérica 'passphrase'.
    assert wpa.get("passphrase") == "frase-larga-8"
    assert wpa.require("passphrase") == "frase-larga-8"


def test_componente_desconocido():
    with pytest.raises(ConfigError, match="componente desconocido"):
        load_settings("nope")


# --- Validación -------------------------------------------------------------


def test_puerto_fuera_de_rango(monkeypatch):
    monkeypatch.setenv("KMS_PORT", "99999")
    with pytest.raises(ConfigError, match="puerto"):
        load_settings("kms")


def test_puerto_no_numerico(monkeypatch):
    monkeypatch.setenv("KMS_PORT", "abc")
    with pytest.raises(ConfigError, match="no numérico"):
        load_settings("kms")


def test_prf_desconocida(monkeypatch):
    monkeypatch.setenv("PRF_NAME", "md5")
    with pytest.raises(ConfigError, match="prf_name"):
        load_settings("kms")


def test_backend_desconocido(monkeypatch):
    monkeypatch.setenv("PROV_DATA_DIR", "/tmp/prov")
    monkeypatch.setenv("REGISTRY_BACKEND", "sqlite")
    with pytest.raises(ConfigError, match="registry_backend"):
        load_settings("prov")


def test_timeout_no_positivo(monkeypatch):
    monkeypatch.setenv("KMS_CLIENT_TIMEOUT", "0")
    with pytest.raises(ConfigError, match="client_timeout"):
        load_settings("kms")


def test_obligatorios_faltantes():
    """Los obligatorios los comprueba require() en el punto de entrada."""
    cfg = load_settings("kms")
    with pytest.raises(ConfigError, match="kms_data_dir"):
        cfg.require("kms_data_dir")
    with pytest.raises(ConfigError, match="kms_token"):
        cfg.require("kms_token")


# --- require() y mensajes accionables ---------------------------------------


def test_require_lanza_con_mensaje_util(monkeypatch):
    monkeypatch.setenv("KMS_DATA_DIR", "/tmp/kms")
    cfg = load_settings("kms")
    with pytest.raises(ConfigError, match="kms_token") as exc:
        cfg.require("kms_token")
    assert "KMS_TOKEN" in str(exc.value)


def test_require_honra_pista_personalizada():
    cfg = Settings(component="kms")
    with pytest.raises(ConfigError, match="usa la pista"):
        cfg.require("algo", "usa la pista")


# --- Archivo de configuración -----------------------------------------------


def test_kmssuite_config_inexistente_da_error_claro(monkeypatch):
    monkeypatch.setenv("KMSSUITE_CONFIG", "/ruta/que/no/existe.toml")
    with pytest.raises(ConfigError, match="KMSSUITE_CONFIG"):
        load_settings("kms")


def test_seccion_inexistente_es_error(tmp_path, monkeypatch):
    ruta = escribir_toml(tmp_path, '[kms]\nkms_data_dir = "d"\n')
    monkeypatch.setenv("KMSSUITE_CONFIG", str(ruta))
    with pytest.raises(ConfigError, match="prov"):
        load_settings("prov")


def test_wpa_host_es_alias_de_host(monkeypatch):
    """WPA_HOST (histórico) se normaliza a 'host' para el suplicante."""
    monkeypatch.setenv("WPA_HOST", "10.0.0.5")
    cfg = load_settings("wpa")
    assert cfg.get("host") == "10.0.0.5"
    assert "wpa_host" not in cfg.values


def test_toml_invalido_da_error_claro(tmp_path):
    (tmp_path / "kmssuite.toml").write_text("[kms\nx=1", encoding="utf-8")
    with pytest.raises(ConfigError, match="TOML"):
        load_settings("kms")


def test_rutas_relativas_se_resuelven_contral_archivo(monkeypatch, tmp_path):
    sub = tmp_path / "cfg"
    sub.mkdir()
    ruta = sub / "kmssuite.toml"
    ruta.write_text('[kms]\nkms_data_dir = "../datos/kms"\n', encoding="utf-8")
    monkeypatch.setenv("KMSSUITE_CONFIG", str(ruta))
    cfg = load_settings("kms")
    assert cfg.get("kms_data_dir") == str((sub.parent / "datos" / "kms").resolve())
    assert cfg.source == str(ruta.resolve())


def test_archivo_de_ejemplo_es_valido():
    ejemplo = Path(__file__).resolve().parents[1] / "config" / "kmssuite.example.toml"
    assert ejemplo.is_file()
    with ejemplo.open("rb") as fh:
        data = tomllib.load(fh)
    assert {"defaults", "kms", "prov", "wpa", "client"} <= set(data)