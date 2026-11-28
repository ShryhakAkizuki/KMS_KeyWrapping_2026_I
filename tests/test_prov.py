import threading

import pytest
from kmssuite.common.server import make_server
from kmssuite.prov.client import KeyRejected, talk
from kmssuite.prov.registry import FileStorage, Registry
from kmssuite.prov.server import make_handler


@pytest.fixture()
def prov(tmp_path):
    reg = Registry(FileStorage(tmp_path / "registry.json"))
    kek = reg.register("c1")
    srv = make_server("127.0.0.1", 0, make_handler(reg, "hmac-sha256"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], kek, reg, tmp_path
    srv.shutdown()
    srv.server_close()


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
    _, _, reg, tmp = prov
    with pytest.raises(ValueError):
        reg.register("c1")
    with pytest.raises(ValueError):
        reg.register("../x")
    assert reg.list_ids() == ["c1"]
    import stat
    assert stat.S_IMODE((tmp / "registry.json").stat().st_mode) == 0o600
