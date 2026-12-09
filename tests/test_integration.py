import socket
import threading

from kmssuite.common.server import make_server
from kmssuite.kms.client import KmsClient
from kmssuite.kms.core import MiniKms
from kmssuite.kms.server import make_handler as kms_handler
from kmssuite.prov.client import talk
from kmssuite.prov.registry import EnvelopeStorage, Registry
from kmssuite.prov.server import make_handler as prov_handler
from kmssuite.wpa.ap import make_handler as ap_handler
from kmssuite.wpa.handshake import derive_pmk, mac_bytes, run_supplicant


def _start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_registro_cifrado_en_reposo_y_persistente(tmp_path):
    registry = Registry(EnvelopeStorage(tmp_path))
    kek = registry.register("c1")
    objects = tmp_path / "kms" / "objects"
    assert kek.hex().encode() not in (objects / "prov-registry.bin").read_bytes()
    assert not (tmp_path / "registry.json").exists()
    reopened = Registry(EnvelopeStorage(tmp_path))
    assert reopened.get("c1") == kek
    EnvelopeStorage(tmp_path).kms.rotate()
    assert Registry(EnvelopeStorage(tmp_path)).get("c1") == kek


def test_flujo_completo_tres_servicios(tmp_path):
    kms_server = _start(make_server("127.0.0.1", 0, kms_handler(MiniKms(tmp_path / "k"), "tok")))
    prov_server = None
    ap_server = None
    try:
        client = KmsClient("127.0.0.1", kms_server.server_address[1], "tok", timeout=5)
        client.put("f", b"datos")
        client.rotate()
        assert client.get("f") == b"datos"

        registry = Registry(EnvelopeStorage(tmp_path / "p", "hkdf-sha256"))
        kek = registry.register("c1")
        prov_server = _start(make_server(
            "127.0.0.1", 0, prov_handler(registry, "hkdf-sha256")
        ))
        replies, _ = talk("127.0.0.1", prov_server.server_address[1], "c1", kek, [b"hola"])
        assert replies == [b"ECO: hola"]

        pmk = derive_pmk("frase-integracion", "KmsLab")
        aa = mac_bytes("aa:bb:cc:00:00:01")
        spa = mac_bytes("aa:bb:cc:00:00:02")
        ap_server = _start(make_server(
            "127.0.0.1", 0, ap_handler(pmk, aa, spa, "hmac-sha1")
        ))
        with socket.create_connection(("127.0.0.1", ap_server.server_address[1]), timeout=5) as sock:
            result = run_supplicant(sock, pmk, aa, spa, "hmac-sha1")
        assert len(result.gtk) == 16
    finally:
        for server in (kms_server, prov_server, ap_server):
            if server is not None:
                server.shutdown()
                server.server_close()
