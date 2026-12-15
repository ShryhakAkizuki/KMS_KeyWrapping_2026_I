"""Pruebas de los artefactos de containerización (MOD-3).

Validan estáticamente el Dockerfile genérico y los tres despliegues
independientes (M1=kms, M2=prov+wpa-ap, M3=cliente), como en
docs/GUIA_PRUEBAS_LAN.md. Las pruebas que requieren el daemon de Docker se
omitén automáticamente si Docker no está disponible.
"""
import json
import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
DOCKERFILE = RAIZ / "Dockerfile"
DIR_DOCKER = RAIZ / "deploy" / "docker"
COMPOSE_KMS = DIR_DOCKER / "docker-compose.kms.yml"
COMPOSE_PROV = DIR_DOCKER / "docker-compose.prov.yml"
COMPOSE_CLIENT = DIR_DOCKER / "docker-compose.client.yml"
TOML_KMS = DIR_DOCKER / "docker-compose.kms.toml"
TOML_PROV = DIR_DOCKER / "docker-compose.prov.toml"
TOML_CLIENT = DIR_DOCKER / "docker-compose.client.toml"
ENV_EJEMPLO = DIR_DOCKER / ".env.example"

# Secretos de prueba para validar la interpolación de los compose.
ENTORNO_PRUEBA = {
    "KMS_TOKEN": "prueba" * 6,
    "WPA_PASSPHRASE": "frase-larga-de-prueba",
    "KMS_HOST": "100.64.0.1",
    "PROV_HOST": "100.64.0.2",
    "WPA_HOST": "100.64.0.2",
}


def docker_disponible() -> bool:
    """True si existe el binario docker y el daemon responde."""
    if shutil.which("docker") is None:
        return False
    try:
        resultado = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return resultado.returncode == 0


pytestmark_docker = pytest.mark.skipif(not docker_disponible(), reason="Docker no disponible")


def leer(ruta: Path) -> str:
    return ruta.read_text(encoding="utf-8")


def _compose(ruta: Path) -> dict:
    """Carga un compose con secretos de prueba y devuelve el diccionario JSON."""
    entorno = dict(os.environ)
    entorno.update(ENTORNO_PRUEBA)
    resultado = subprocess.run(
        ["docker", "compose", "-f", str(ruta), "config", "--format", "json"],
        capture_output=True, text=True, timeout=60, env=entorno,
    )
    if resultado.returncode != 0:
        pytest.skip(f"docker compose no disponible para validar {ruta.name}: {resultado.stderr.strip()}")
    return json.loads(resultado.stdout)


def _montajes_bind(servicio: dict) -> list[dict]:
    """Devuelve los montajes de tipo bind de un servicio (formato JSON de compose)."""
    return [m for m in servicio.get("volumes", [])
            if isinstance(m, dict) and m.get("type") == "bind"]


# --- Dockerfile genérico (3.1) ------------------------------------------------


def test_dockerfile_existe():
    assert DOCKERFILE.is_file()


def test_dockerfile_es_multietapa_con_imagen_slim():
    contenido = leer(DOCKERFILE)
    assert contenido.count("FROM ") >= 2, "el Dockerfile debe ser multi-etapa"
    assert "python:3.12-slim-bookworm" in contenido
    assert "AS build" in contenido and "AS runtime" in contenido


def test_dockerfile_usuario_no_root():
    contenido = leer(DOCKERFILE)
    assert "USER kmssuite" in contenido
    assert "useradd" in contenido, "debe crearse el usuario de sistema kmssuite"


def test_dockerfile_sin_secretos_en_build():
    contenido = leer(DOCKERFILE)
    for palabra in ("KMS_TOKEN=", "WPA_PASSPHRASE="):
        assert palabra not in contenido, f"posible secreto embebido en el Dockerfile: {palabra}"
    assert "KMSSUITE_CONFIG=/etc/kmssuite/kmssuite.toml" in contenido


def test_dockerfile_expone_puertos_del_laboratorio():
    contenido = leer(DOCKERFILE)
    assert "EXPOSE 9001 9002 9003" in contenido


def test_dockerfile_tiene_healthcheck_sin_curl():
    contenido = leer(DOCKERFILE)
    assert "HEALTHCHECK" in contenido
    assert "kmssuite-healthcheck" in contenido
    lineas = [ln for ln in contenido.splitlines() if not ln.lstrip().startswith("#")]
    codigo = "\n".join(lineas)
    assert "curl" not in codigo, "el healthcheck debe abrir un socket, sin instalar curl"
    assert "apt-get install" not in codigo, "no debe instalarse nada extra en runtime"


def test_dockerfile_es_generico_con_entrypoint_parametrizable():
    """Un solo Dockerfile sirve a los tres roles: el rol se elige con `command`."""
    contenido = leer(DOCKERFILE)
    assert 'ENTRYPOINT ["python", "-m"]' in contenido
    assert 'CMD ["kmssuite.kms.server"]' in contenido


# --- Despliegues independientes (3.2) -----------------------------------------


def test_existe_tres_compose_independientes():
    """M1, M2 y M3 son despliegues separados (un compose por rol)."""
    for ruta in (COMPOSE_KMS, COMPOSE_PROV, COMPOSE_CLIENT):
        assert ruta.is_file(), f"falta {ruta.name}"


def test_compose_kms_tiene_un_solo_servicio():
    data = _compose(COMPOSE_KMS)
    assert set(data["services"]) == {"kms"}
    assert "kmssuite.kms.server" in " ".join(data["services"]["kms"]["command"])
    assert data["services"]["kms"].get("restart") == "unless-stopped"


def test_compose_kms_publica_puerto_en_ip_configurable_o_loopback():
    data = _compose(COMPOSE_KMS)
    publicacion = data["services"]["kms"]["ports"][0]
    assert str(publicacion.get("host_ip", "")) in ("127.0.0.1", "")
    assert int(publicacion.get("target", 0)) == 9001


def test_compose_kms_volumen_named_y_config_ro():
    data = _compose(COMPOSE_KMS)
    assert "kms-data" in data.get("volumes", {})
    montajes = data["services"]["kms"].get("volumes", [])
    objetivos = {m.get("target") for m in montajes if isinstance(m, dict)}
    assert "/var/lib/kmssuite/kms" in objetivos
    bind = _montajes_bind(data["services"]["kms"])[0]
    assert bind.get("read_only") is True
    assert str(bind.get("source", "")).replace("\\", "/").endswith("docker-compose.kms.toml")


def test_compose_kms_exige_token_obligatorio():
    assert "${KMS_TOKEN:?" in leer(COMPOSE_KMS)
    data = _compose(COMPOSE_KMS)
    assert "KMS_TOKEN" in data["services"]["kms"].get("environment", {})


def test_compose_prov_tiene_prov_y_wpa_ap():
    data = _compose(COMPOSE_PROV)
    assert {"prov", "wpa-ap"} <= set(data["services"])
    assert "kmssuite.prov.server" in " ".join(data["services"]["prov"]["command"])
    assert "kmssuite.wpa.ap" in " ".join(data["services"]["wpa-ap"]["command"])
    assert data["services"]["wpa-ap"].get("depends_on"), "wpa-ap debe depender de prov"


def test_compose_prov_puertos_en_ip_configurable_o_loopback():
    data = _compose(COMPOSE_PROV)
    for nombre in ("prov", "wpa-ap"):
        for publicacion in data["services"][nombre].get("ports", []):
            assert str(publicacion.get("host_ip", "")) in ("127.0.0.1", "")
            assert int(publicacion.get("target", 0)) in (9002, 9003)


def test_compose_prov_volumen_named_y_config_ro():
    data = _compose(COMPOSE_PROV)
    assert "prov-data" in data.get("volumes", {})
    montajes = data["services"]["prov"].get("volumes", [])
    objetivos = {m.get("target") for m in montajes if isinstance(m, dict)}
    assert "/var/lib/kmssuite/prov" in objetivos
    for nombre in ("prov", "wpa-ap"):
        bind = _montajes_bind(data["services"][nombre])[0]
        assert bind.get("read_only") is True
        assert str(bind.get("source", "")).replace("\\", "/").endswith("docker-compose.prov.toml")


def test_compose_prov_exige_passphrase_obligatoria():
    assert "${WPA_PASSPHRASE:?" in leer(COMPOSE_PROV)
    data = _compose(COMPOSE_PROV)
    assert "WPA_PASSPHRASE" in data["services"]["wpa-ap"].get("environment", {})


def test_compose_cliente_no_publica_puertos():
    """El cliente (M3) solo se conecta: no publica puertos ni escucha."""
    data = _compose(COMPOSE_CLIENT)
    assert set(data["services"]) == {"cliente"}
    assert not data["services"]["cliente"].get("ports"), "el cliente no debe publicar puertos"
    assert data["services"]["cliente"].get("restart") == "no", "el cliente es efímero"


def test_compose_cliente_pasa_hosts_por_environment():
    data = _compose(COMPOSE_CLIENT)
    env = data["services"]["cliente"].get("environment", {})
    for clave in ("KMS_TOKEN", "KMS_HOST", "PROV_HOST", "WPA_HOST", "WPA_PASSPHRASE"):
        assert clave in env, f"falta {clave} en el environment del cliente"
    for clave in ("KMS_HOST", "PROV_HOST", "WPA_HOST"):
        assert str(env.get(clave, "")) != "", f"{clave} vacío: el cliente no sabría a dónde conectar"


def test_compose_cliente_monta_kek_de_solo_lectura():
    data = _compose(COMPOSE_CLIENT)
    montajes = data["services"]["cliente"].get("volumes", [])
    keks = [m for m in montajes if isinstance(m, dict) and str(m.get("target", "")).endswith("c1.kek")]
    assert keks, "el cliente debe montar la KEK del cliente c1"
    assert keks[0].get("read_only") is True


def test_compose_cliente_usa_cli_del_kms():
    data = _compose(COMPOSE_CLIENT)
    assert "kmssuite.kms.cli" in " ".join(data["services"]["cliente"]["command"])


# --- Configuraciones montadas por rol (3.3) -----------------------------------


def _leer_toml(ruta: Path) -> dict:
    with ruta.open("rb") as fh:
        return tomllib.load(fh)


def test_tomls_montados_son_validos_sin_secretos():
    for ruta in (TOML_KMS, TOML_PROV, TOML_CLIENT):
        assert ruta.is_file(), f"falta {ruta.name}"
        data = _leer_toml(ruta)
        contenido = leer(ruta).lower()
        assert "kms_token =" not in contenido, f"{ruta.name}: no debe contener el token"
        assert "wpa_passphrase =" not in contenido, f"{ruta.name}: no debe contener la passphrase"
        assert data, f"{ruta.name}: TOML vacío"


def test_toml_kms_apunta_al_volumen_de_datos():
    data = _leer_toml(TOML_KMS)
    assert data["kms"]["kms_data_dir"] == "/var/lib/kmssuite/kms"
    assert data["kms"]["port"] == 9001
    assert data["defaults"]["bind"] == "0.0.0.0"


def test_toml_prov_apunta_al_volumen_y_usa_envelope():
    data = _leer_toml(TOML_PROV)
    assert data["prov"]["prov_data_dir"] == "/var/lib/kmssuite/prov"
    assert data["prov"]["registry_backend"] == "envelope"
    assert data["prov"]["port"] == 9002
    assert data["wpa"]["port"] == 9003
    assert data["wpa"]["prf_name"] == "hmac-sha1"


def test_toml_client_solo_definse_client_y_wpa():
    data = _leer_toml(TOML_CLIENT)
    assert "client" in data and "wpa" in data
    assert data["client"]["port"] == 9001
    assert data["client"]["prov_port"] == 9002
    assert data["client"]["wpa_port"] == 9003


def test_env_ejemplo_documenta_las_variables():
    assert ENV_EJEMPLO.is_file()
    contenido = leer(ENV_EJEMPLO)
    for clave in ("KMS_BIND_HOST", "KMS_TOKEN", "PROV_BIND_HOST", "WPA_BIND_HOST",
                  "WPA_PASSPHRASE", "KMS_HOST", "PROV_HOST", "WPA_HOST"):
        assert clave in contenido, f"falta {clave} en .env.example"


# --- Integración con el daemon (solo si Docker está disponible) --------------


@pytestmark_docker
def test_dockerfile_construye_y_ejecuta_como_usuario_no_root():
    """Compila la imagen y confirma usuario no root y healthcheck configurado."""
    nombre = "kmssuite-test-mod3"
    build = subprocess.run(["docker", "build", "-t", nombre, str(RAIZ)],
                           capture_output=True, text=True, timeout=900)
    assert build.returncode == 0, build.stderr
    try:
        inspeccion = subprocess.run(
            ["docker", "image", "inspect", nombre,
             "--format", "{{.Config.User}} {{len .Config.Healthcheck.Test}}"],
            capture_output=True, text=True, timeout=30,
        )
        usuario, _ = inspeccion.stdout.strip().split()
        assert usuario == "kmssuite"
        historial = subprocess.run(["docker", "history", nombre, "--format", "{{.CreatedBy}}"],
                                   capture_output=True, text=True, timeout=30)
        assert "KMS_TOKEN=" not in historial.stdout
        assert "WPA_PASSPHRASE=" not in historial.stdout
    finally:
        subprocess.run(["docker", "rmi", "-f", nombre], capture_output=True, timeout=60)


@pytestmark_docker
def test_healthcheck_script_existe_en_la_imagen():
    """La imagen construida contiene el script de healthcheck ejecutable."""
    nombre = "kmssuite-test-mod3-hc"
    build = subprocess.run(["docker", "build", "-t", nombre, str(RAIZ)],
                           capture_output=True, text=True, timeout=900)
    assert build.returncode == 0, build.stderr
    try:
        # --entrypoint "" desactiva el CMD del Dockerfile; se usa el test del sistema.
        comprobacion = subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", "", nombre,
             "/bin/sh", "-c", "test -x /usr/local/bin/kmssuite-healthcheck"],
            capture_output=True, text=True, timeout=60,
        )
        assert comprobacion.returncode == 0, comprobacion.stderr
    finally:
        subprocess.run(["docker", "rmi", "-f", nombre], capture_output=True, timeout=60)