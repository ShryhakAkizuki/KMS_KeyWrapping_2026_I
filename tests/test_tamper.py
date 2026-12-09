import base64
import threading

import pytest

from kmssuite.common.server import make_server
from kmssuite.prov.client import KeyRejected, talk
from kmssuite.prov.registry import FileStorage, Registry
from kmssuite.prov.server import make_handler
from kmssuite.tools.pcap_scan import key_leaks
from kmssuite.tools.tamper_proxy import make_handle


def _start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture()
def stack(tmp_path):
    registry = Registry(FileStorage(tmp_path / "registry.json"))
    kek = registry.register("c1")
    real = _start(make_server("127.0.0.1", 0, make_handler(registry, "hmac-sha256")))
    target = ("127.0.0.1", real.server_address[1])
    proxies = []

    def proxy(mode):
        server = _start(make_server("127.0.0.1", 0, make_handle(target, mode)))
        proxies.append(server)
        return server.server_address[1]

    yield kek, proxy
    for server in [real, *proxies]:
        server.shutdown()
        server.server_close()


def test_proxy_pass_no_rompe_nada(stack):
    kek, proxy = stack
    replies, _ = talk("127.0.0.1", proxy("pass"), "c1", kek, [b"hola"])
    assert replies == [b"ECO: hola"]


def test_alteracion_en_transito_es_rechazada(stack):
    kek, proxy = stack
    with pytest.raises(KeyRejected, match="ICV"):
        talk("127.0.0.1", proxy("flip"), "c1", kek, [b"hola"])


def test_pcap_scan_detecta_fugas():
    key = bytes(range(32))
    assert key_leaks(b"xx" + key + b"yy", key) == ["binario"]
    assert key_leaks(base64.b64encode(key), key) == ["base64"]
    assert key_leaks(key.hex().encode(), key) == ["hex"]
    assert key_leaks(b"nada que ver", key) == []
