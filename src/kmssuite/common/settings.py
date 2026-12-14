"""Configuración centralizada: defaults < archivo TOML < variables de entorno."""
from __future__ import annotations

import os
import sys
import tomllib  # 1.1: se usa el import de stdlib cuando existe
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if sys.version_info < (3, 11):  # Python 3.10: tomli (dependencia condicional)
    import tomli as tomllib  # type: ignore[no-redef]

# Nombres de archivo admitidos como configuración del paquete.
CONFIG_NAME = "kmssuite.toml"

# Valores seguros y portables por defecto (MOD-1/1.5: bind pasa a 127.0.0.1).
DEFAULTS: dict[str, Any] = {
    "bind": "127.0.0.1",
    "log_level": "INFO",
    "prf_name": "hmac-sha256",
    "client_timeout": 30.0,
}

# Puertos por componente (se usan cuando el componente no define su propio puerto).
DEFAULT_PORTS: dict[str, int] = {"kms": 9001, "prov": 9002, "wpa": 9003, "client": 9001}

# Prefijo de variables de entorno por componente (compatibilidad con los nombres históricos).
COMPONENT_PREFIX: dict[str, str] = {"kms": "KMS_", "prov": "PROV_", "wpa": "WPA_", "client": "KMS_"}

# Claves que se convierten a int antes de validar.
INT_FIELDS = {"port", "client_port"}

# Claves que se convierten a float.
FLOAT_FIELDS = {"client_timeout"}

# Valores admitidos (validación de 1.2/_validate).
PRF_NAMES = ("hmac-sha1", "hmac-sha256", "hkdf-sha256")
REGISTRY_BACKENDS = ("file", "envelope")

# Claves de ruta: las relativas del TOML se resuelven contra su directorio.
PATH_FIELDS = {"kms_data_dir", "prov_data_dir", "registry_path", "registry_file"}

# Claves alternativas de host por componente (el suplicante usa WPA_HOST históricamente).
HOST_ALIASES: dict[str, str] = {"wpa": "wpa_host"}

# Claves obligatorias por componente (1.2).
REQUIRED: dict[str, tuple[str, ...]] = {
    "kms": ("kms_data_dir", "kms_token"),
    "prov": ("prov_data_dir",),
    "wpa": ("wpa_passphrase",),
    "client": ("kms_token",),
}

# Pistas accionables para los campos obligatorios.
HINTS: dict[str, str] = {
    "kms_data_dir": 'Define "kms_data_dir" en la sección [kms] del TOML o exporta KMS_DATA_DIR=/ruta/segura',
    "kms_token": 'Exporta KMS_TOKEN (genera uno con: python -c "import secrets; print(secrets.token_hex(24))")',
    "prov_data_dir": 'Define "prov_data_dir" en la sección [prov] del TOML o exporta PROV_DATA_DIR=/ruta/segura',
    "wpa_passphrase": 'Exporta WPA_PASSPHRASE (frase de 8 a 63 caracteres) o defínela en la sección [wpa]',
}


class ConfigError(Exception):
    """Error de configuración con mensaje accionable."""


@dataclass
class Settings:
    """Contenedor tipado de configuración resuelta."""

    component: str
    values: dict[str, Any] = field(default_factory=dict)
    source: str | None = None

    def get(self, name: str, default: Any = None) -> Any:
        """Devuelve el valor de `name` o `default` si no está definido."""
        return self.values.get(name, default)

    def require(self, name: str, hint: str | None = None) -> Any:
        """Devuelve el valor de `name` o lanza ConfigError con la pista indicada."""
        value = self.values.get(name)
        if value is None or value == "":
            raise ConfigError(
                f"falta la configuración obligatoria '{name}': {hint or HINTS.get(name, 'revisa config/kmssuite.example.toml')}"
            )
        return value


def load_settings(component: str) -> Settings:
    """Carga la configuración del componente: defaults < TOML < variables de entorno."""
    if component not in COMPONENT_PREFIX:
        raise ConfigError(f"componente desconocido: {component} (usa {'|'.join(sorted(COMPONENT_PREFIX))})")
    values: dict[str, Any] = dict(DEFAULTS)
    values["port"] = DEFAULT_PORTS[component]
    path = _find_config_file()
    data: dict[str, Any] = {}
    if path is not None:
        data = _read_toml(path)
        section = data.get(component)
        if not isinstance(section, dict):
            raise ConfigError(f"falta la sección [{component}] en {path}: define una tabla [{component}]")
        for key, value in section.items():
            values[key] = _convert(key, value, origin=f"{path} [{component}]")
        # Rutas relativas del TOML relativas al directorio del archivo.
        base = path.parent
        for key in list(values):
            if key in PATH_FIELDS and isinstance(values[key], str):
                values[key] = str((base / values[key]).resolve())
    values = _apply_env(component, values)
    # Alias de host del suplicante (histórico WPA_HOST -> host).
    alias = HOST_ALIASES.get(component)
    if alias and values.get(alias):
        values.setdefault("host", values[alias])
    values.pop(alias, None)
    # Sinónimos de la passphrase de WPA: 'passphrase' y 'wpa_passphrase'.
    if component == "wpa":
        frase = values.get("passphrase") or values.get("wpa_passphrase", "")
        values["passphrase"] = frase
        values["wpa_passphrase"] = frase
    settings = Settings(component=component, values=values, source=str(path) if path else None)
    _validate(component, settings)
    return settings


def _find_config_file() -> Path | None:
    """Devuelve el archivo de configuración activo (KMSSUITE_CONFIG > ./kmssuite.toml > config/kmssuite.toml)."""
    override = os.environ.get("KMSSUITE_CONFIG", "").strip()
    candidates: list[Path] = []
    if override:
        candidates.append(Path(override))
    else:
        candidates.append(Path.cwd() / CONFIG_NAME)
        candidates.append(Path.cwd() / "config" / CONFIG_NAME)
    for path in candidates:
        if path.is_file():
            return path.resolve()
        if override:
            raise ConfigError(f"no se encontró el archivo de configuración indicado en KMSSUITE_CONFIG: {path}")
    return None


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"sintaxis TOML inválida en {path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"no se pudo leer {path}: {exc}") from exc


def _convert(key: str, value: Any, origin: str) -> Any:
    """Convierte y valida el tipo de un valor de configuración."""
    try:
        if key in INT_FIELDS:
            return int(value)
        if key in FLOAT_FIELDS:
            return float(value)
    except (TypeError, ValueError):
        raise ConfigError(f"valor no numérico para '{key}' en {origin}: {value!r}") from None
    if not isinstance(value, (str, int, float, bool)):
        raise ConfigError(f"valor no admitido para '{key}' en {origin}: {value!r} (usa cadena, entero o flotante)")
    return str(value)


def _known_names(component: str) -> dict[str, str]:
    """Mapa clave -> variable de entorno histórica (compatibilidad con los ~20 nombres existentes)."""
    prefix = COMPONENT_PREFIX[component]
    names = {
        "bind": prefix + "BIND",
        "port": prefix + "PORT",
        "log_level": "LOG_LEVEL",
        "prf_name": "WPA_PRF" if component == "wpa" else "PRF_NAME",
        "client_timeout": "KMS_CLIENT_TIMEOUT",
        "kms_data_dir": "KMS_DATA_DIR",
        "kms_token": "KMS_TOKEN",
        "prov_data_dir": "PROV_DATA_DIR",
        "registry_backend": "REGISTRY_BACKEND",
        "registry_path": "REGISTRY_PATH",
        "host": prefix + "HOST",
    }
    if component == "wpa":
        # Histórico: WPA_PASSPHRASE se resuelve en la clave genérica 'passphrase'.
        names.update({
            "passphrase": "WPA_PASSPHRASE",
            "wpa_ssid": "WPA_SSID",
            "wpa_ap_mac": "WPA_AP_MAC",
            "wpa_sta_mac": "WPA_STA_MAC",
        })
        names["host"] = "WPA_HOST"
    return names


def _apply_env(component: str, values: dict[str, Any]) -> dict[str, Any]:
    """Aplica las variables de entorno (y nombres históricos) sobre los valores previos."""
    out = dict(values)
    names = _known_names(component)
    for key, name in names.items():
        raw = os.environ.get(name)
        if raw is None:
            continue
        if not raw.strip():
            raise ConfigError(f"la variable de entorno {name} está vacía; define un valor o elimínala")
        out[key] = _convert(key, raw, origin=f"variable {name}")
    # Variables no previstas con el prefijo del componente (p. ej. KMS_HOST en el cliente).
    prefix = COMPONENT_PREFIX[component]
    for name, raw in os.environ.items():
        if not name.startswith(prefix) or name in names.values() or not raw.strip():
            continue
        key = name[len(prefix):].lower()
        if key not in out:
            out[key] = _convert(key, raw, origin=f"variable {name}")
    return out


def _validate(component: str, settings: Settings) -> None:
    """Valida puertos, PRF, backend, timeout y campos obligatorios del componente."""
    values = settings.values
    for key in ("port", "client_port"):
        if key in values:
            port = values[key]
            if not isinstance(port, int) or not 1 <= port <= 65535:
                raise ConfigError(f"'{key}' debe ser un puerto entre 1 y 65535 (recibido: {port!r})")
    prf = values.get("prf_name")
    if prf is not None and prf not in PRF_NAMES:
        raise ConfigError(f"prf_name desconocido: {prf!r} (opciones: {', '.join(PRF_NAMES)})")
    backend = values.get("registry_backend")
    if backend is not None and backend not in REGISTRY_BACKENDS:
        raise ConfigError(f"registry_backend desconocido: {backend!r} (opciones: {', '.join(REGISTRY_BACKENDS)})")
    timeout = values.get("client_timeout")
    if timeout is not None:
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ConfigError(f"client_timeout debe ser un número mayor que 0 (recibido: {timeout!r})")
    # Los campos obligatorios por componente se comprueban con Settings.require() en el
    # punto de entrada (1.4), para que el mensaje nombre la variable y dé la pista.


def required_fields(component: str) -> tuple[str, ...]:
    """Campos obligatorios del componente (a comprobar con Settings.require en main())."""
    return REQUIRED.get(component, ())