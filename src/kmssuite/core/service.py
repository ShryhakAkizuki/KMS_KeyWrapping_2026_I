"""Capa de aplicación (MOD-4/4.1): fachada única que consumen CLI, GUI y servicios.

Regla de negocio centralizada aquí: validación de entradas y construcción de
los clientes/almacenes. La GUI y las CLI NO leen ``os.environ`` ni repiten
reglas: reciben un ``Settings`` explícito y delegan en ``AppServices``.
"""
from __future__ import annotations

import re
import socket
import threading
from dataclasses import dataclass

from kmssuite.common.settings import Settings, load_settings
from kmssuite.kms.client import KmsClient
from kmssuite.kms.core import MiniKms, _ID_RE
from kmssuite.prov.proto import CLIENT_ID_RE
from kmssuite.prov.registry import Registry, storage_from_settings
from kmssuite.wpa.handshake import HandshakeError, derive_pmk, mac_bytes, run_authenticator, run_supplicant

# Longitud de passphrase WPA admitida (misma regla que deploy/deploy.sh).
PASSPHRASE_MIN = 8
PASSPHRASE_MAX = 63

# MAC válida: aa:bb:cc:dd:ee:ff
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")

# Valores por defecto de la pantalla WPA (coinciden con config/kmssuite.example.toml).
DEFAULT_SSID = "KmsLab"
DEFAULT_AP_MAC = "aa:bb:cc:00:00:01"
DEFAULT_STA_MAC = "aa:bb:cc:00:00:02"
DEFAULT_WPA_PRF = "hmac-sha1"

# Directorio por defecto del Mini-KMS local si la configuración no define uno.
DEFAULT_DATA_DIR = ".kmssuite-kms"

# Campo de caché de Settings por componente.
_SETTING_CACHE = {"kms": "_kms_settings", "prov": "_prov_settings",
                  "wpa": "_wpa_settings", "client": "_client_settings"}


class InputError(Exception):
    """Entrada inválida detectada por la fachada (id, MAC, passphrase...)."""


def validate_obj_id(obj_id: str) -> str:
    """Valida un id de objeto del Mini-KMS reutilizando _ID_RE de kms/core.py."""
    if not isinstance(obj_id, str) or not _ID_RE.match(obj_id):
        raise InputError(f"id inválido: {obj_id!r} (1-64 caracteres; letras, dígitos, '.', '_' o '-')")
    return obj_id


def validate_client_id(client_id: str) -> str:
    """Valida un id de cliente de provisión reutilizando CLIENT_ID_RE de prov/proto.py."""
    if not isinstance(client_id, str) or not CLIENT_ID_RE.fullmatch(client_id):
        raise InputError(f"client_id inválido: {client_id!r} (1-32 caracteres; letras, dígitos, '.', '_' o '-')")
    return client_id


def validate_passphrase(passphrase: str) -> str:
    """Valida la passphrase WPA (8-63 caracteres, misma regla que deploy/deploy.sh)."""
    if not isinstance(passphrase, str) or not PASSPHRASE_MIN <= len(passphrase) <= PASSPHRASE_MAX:
        raise InputError(f"la passphrase debe tener entre {PASSPHRASE_MIN} y {PASSPHRASE_MAX} caracteres")
    return passphrase


def validate_mac(mac: str) -> bytes:
    """Valida una MAC 'aa:bb:cc:dd:ee:ff' y la convierte a bytes."""
    if not isinstance(mac, str) or not _MAC_RE.fullmatch(mac):
        raise InputError(f"MAC inválida: {mac!r} (formato aa:bb:cc:dd:ee:ff)")
    return mac_bytes(mac)


@dataclass(frozen=True)
class WpaLocalResult:
    """Resultado del handshake WPA simulado en local (sin red)."""

    kck: bytes
    kek: bytes
    tk: bytes
    gtk: bytes


class AppServices:
    """Fachada de la capa de aplicación: no lee os.environ, solo Settings explícitos."""

    def __init__(self, kms_settings: Settings | None = None, prov_settings: Settings | None = None,
                 wpa_settings: Settings | None = None, client_settings: Settings | None = None):
        self._kms_settings = kms_settings
        self._prov_settings = prov_settings
        self._wpa_settings = wpa_settings
        self._client_settings = client_settings

    # ---------- factorías de configuración ----------
    def _get_settings(self, component: str) -> Settings:
        """Devuelve (y cachea) los Settings del componente indicado."""
        attr = _SETTING_CACHE[component]
        cached = getattr(self, attr)
        if cached is None:
            cached = load_settings(component)
            setattr(self, attr, cached)
        return cached

    def kms_settings(self) -> Settings:
        """Settings de [kms] (cacheados)."""
        return self._get_settings("kms")

    def prov_settings(self) -> Settings:
        """Settings de [prov] (cacheados)."""
        return self._get_settings("prov")

    def wpa_settings(self) -> Settings:
        """Settings de [wpa] (cacheados)."""
        return self._get_settings("wpa")

    def client_settings(self) -> Settings:
        """Settings de [client] (cacheados)."""
        return self._get_settings("client")

    # ---------- Mini-KMS ----------
    def kms(self) -> KmsClient | MiniKms:
        """Devuelve KmsClient (si la config define host) o MiniKms local; según config."""
        cfg = self.kms_settings()
        if cfg.get("host"):
            return KmsClient(str(cfg.get("host")), int(cfg.get("port", 9001)),
                             str(cfg.require("kms_token")),
                             timeout=float(cfg.get("client_timeout", 30.0)))
        return MiniKms(str(cfg.get("kms_data_dir") or DEFAULT_DATA_DIR),
                       prf_name=str(cfg.get("prf_name", "hmac-sha256")))

    def put(self, obj_id: str, data: bytes, overwrite: bool = False) -> str:
        """Guarda un objeto cifrado (id validado con _ID_RE reutilizado)."""
        validate_obj_id(obj_id)
        return self.kms().put(obj_id, data, overwrite=overwrite)

    def get(self, obj_id: str) -> bytes:
        """Recupera un objeto descifrado."""
        validate_obj_id(obj_id)
        return self.kms().get(obj_id)

    def rotate(self) -> int:
        """Rota la KEK activa y reenvuelve las DEK pendientes."""
        return self.kms().rotate()

    def list_objects(self) -> list[dict]:
        """Lista los objetos del almacén."""
        return self.kms().list_objects()

    def status(self) -> dict:
        """Estado del Mini-KMS (versión activa, PRF, nº de objetos)."""
        return self.kms().status()

    # ---------- Provisión ----------
    def registry(self) -> Registry:
        """Registry con FileStorage o EnvelopeStorage según registry_backend."""
        return Registry(storage_from_settings(self.prov_settings()))

    def register_client(self, client_id: str) -> bytes:
        """Registra un cliente en el registro de KEK (id validado con CLIENT_ID_RE)."""
        validate_client_id(client_id)
        return self.registry().register(client_id)

    def list_clients(self) -> list[str]:
        """Ids de clientes registrados en el registro."""
        return self.registry().list_ids()

    # ---------- WPA2 (local, sin red) ----------
    def wpa_handshake_local(self, passphrase: str | None = None, ssid: str | None = None,
                            ap_mac: str | None = None, sta_mac: str | None = None,
                            prf_name: str | None = None) -> WpaLocalResult:
        """Simulación WPA local en un hilo con socket.socketpair() (existe en Windows)."""
        cfg = self.wpa_settings()
        passphrase = validate_passphrase(passphrase if passphrase is not None else str(cfg.require("wpa_passphrase")))
        ssid = ssid if ssid is not None else str(cfg.get("wpa_ssid", DEFAULT_SSID))
        ap_mac = ap_mac if ap_mac is not None else str(cfg.get("wpa_ap_mac", DEFAULT_AP_MAC))
        sta_mac = sta_mac if sta_mac is not None else str(cfg.get("wpa_sta_mac", DEFAULT_STA_MAC))
        prf_name = prf_name if prf_name is not None else str(cfg.get("prf_name", DEFAULT_WPA_PRF))
        ap = validate_mac(ap_mac)
        sta = validate_mac(sta_mac)
        return _wpa_local_pair(passphrase, ssid, ap, sta, prf_name)

    def wpa_handshake_local_fail(self, passphrase: str, ssid: str | None = None) -> None:
        """Handshake local que DEBE fallar (passphrase equivocada en el AP).

        El AP rechaza el MIC del msg2 y cierra el socket; el suplicante ve la
        conexión cerrada (o un MIC inválido). La fachada traduce ambos a un
        rechazo silencioso (retorna None) para que la GUI lo registre.
        Si el AP aceptara una passphrase equivocada, se lanza HandshakeError
        (fallo grave: nunca secontinúa con integridad comprometida).
        """
        cfg = self.wpa_settings()
        ssid = ssid if ssid is not None else str(cfg.get("wpa_ssid", DEFAULT_SSID))
        ap = validate_mac(str(cfg.get("wpa_ap_mac", DEFAULT_AP_MAC)))
        sta = validate_mac(str(cfg.get("wpa_sta_mac", DEFAULT_STA_MAC)))
        prf_name = str(cfg.get("prf_name", DEFAULT_WPA_PRF))
        try:
            _wpa_local_pair(passphrase, ssid, ap, sta, prf_name, wrong_ap_passphrase=True)
        except (HandshakeError, ConnectionError):
            return  # el rechazo esperado se manifiesta como HandshakeError o cierre de conexión
        # Si no se lanzó nada, el AP aceptó una passphrase equivocada: fallo grave.
        raise HandshakeError("el AP aceptó una passphrase equivocada (no debió)")


def _wpa_local_pair(passphrase: str, ssid: str, ap: bytes, sta: bytes, prf_name: str,
                    wrong_ap_passphrase: bool = False) -> WpaLocalResult:
    """Ejecuta AP (hilo) + suplicante sobre socketpair; devuelve la PTK/GTK del suplicante."""
    pmk = derive_pmk(passphrase, ssid)
    ap_pmk = derive_pmk("frase-equivoca-" + passphrase, ssid) if wrong_ap_passphrase else pmk

    srv, cli = socket.socketpair()
    result: dict[str, object] = {}

    def _auth() -> None:
        try:
            result["res"] = run_authenticator(srv, ap_pmk, ap, sta, prf_name)
        except HandshakeError as exc:
            result["error"] = exc
        except OSError:
            pass  # el suplicante cerró el socket: no hay nada más que reportar
        finally:
            srv.close()

    thread = threading.Thread(target=_auth, daemon=True)
    thread.start()
    try:
        res = run_supplicant(cli, pmk, ap, sta, prf_name)
    except HandshakeError:
        thread.join(timeout=10)
        raise
    finally:
        try:
            cli.close()
        except OSError:
            pass
        thread.join(timeout=10)
    if "error" in result:
        raise HandshakeError(str(result["error"]))
    ptk = res.ptk
    return WpaLocalResult(kck=ptk.kck, kek=ptk.kek, tk=ptk.tk, gtk=res.gtk)