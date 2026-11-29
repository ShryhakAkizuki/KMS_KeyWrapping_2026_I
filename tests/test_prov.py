import os
import stat
import threading

import pytest

from kmssuite.common.server import make_server
from kmssuite.prov.client import KeyRejected, talk
from kmssuite.prov.registry import FileStorage, Registry
from kmssuite.prov.server import make_handler


@pytest.fixture()
def prov(tmp_path):
    registry = Registry(FileStorage(tmp_path / "registry.json"))
    kek = registry.register("c1")
    server = make_server("127.0.0.1", 0, make_handler(registry, "hmac-sha256"))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], kek, registry, tmp_path
    server.shutdown()
    server.server_close()


def test_sesion_completa(prov):
    port, kek, _, _ = prov
    replies, key = talk("127.0.0.1", port, "c1", kek, [b"hola", b"adios"])
    assert replies == [b"ECO: hola", b"ECO: adios"]
    assert len(key) == 32


def test_cada_sesion_tiene_clave_distinta(prov):
    port, kek, _, _ = prov
    assert talk("127.0.0.1", port, "c1", kek, [])[1] != talk("127.0.0.1", port, "c1", kek, [])[1]


def test_cliente_desconocido(prov):
    port, kek, _, _ = prov
    with pytest.raises(KeyRejected, match="desconocido"):
        talk("127.0.0.1", port, "zzz", kek, [])


def test_kek_equivocada_rechaza_por_icv(prov):
    port, _, _, _ = prov
    with pytest.raises(KeyRejected, match="ICV"):
        talk("127.0.0.1", port, "c1", b"\x07" * 32, [])


def test_registro_valida_ids_y_duplicados(prov):
    _, _, registry, tmp_path = prov
    with pytest.raises(ValueError):
        registry.register("c1")
    with pytest.raises(ValueError):
        registry.register("../x")
    assert registry.list_ids() == ["c1"]
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "registry.json").stat().st_mode) == 0o600
