"""Pruebas de portabilidad (MOD-2): guardas POSIX y encoding explícito."""
import os
import stat
import sys
from pathlib import Path

from kmssuite.bench.run_bench import FIELDS, cpu_name
from kmssuite.common.fsutil import atomic_write
from kmssuite.kms.core import MiniKms
from kmssuite.prov.client import main as prov_client_main
from kmssuite.prov.registry import FileStorage, Registry
from kmssuite.prov.registry_cli import main as registry_cli_main


def test_atomic_write_en_ambos_sistemas(tmp_path):
    """La escritura atómica funciona en Windows y POSIX; el modo solo se exige en POSIX (2.1)."""
    path = tmp_path / "secreto.bin"
    atomic_write(path, b"datos")
    assert path.read_bytes() == b"datos"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_mini_kms_crea_directorios_en_windows(tmp_path):
    """mkdir(mode=0o700) no rompe en Windows: solo ignora el modo (2.2)."""
    kms = MiniKms(tmp_path / "datos")
    kms.put("obj", b"contenido")
    assert (tmp_path / "datos" / "keks" / "v1.key").is_file()
    assert (tmp_path / "datos" / "objects" / "obj.dek.json").read_text(encoding="utf-8")


def test_file_storage_crea_directorio_padre(tmp_path):
    """FileStorage mkdir portable: el directorio padre se crea en cualquier SO (2.2)."""
    storage = FileStorage(tmp_path / "sub" / "dir" / "registry.json")
    storage.write(b"{}")
    assert storage.read() == b"{}"
    if os.name == "posix":
        assert stat.S_IMODE(tmp_path.stat().st_mode) in (0o700, 0o755, 0o775)


def test_registry_cli_escribe_ascii(tmp_path, monkeypatch):
    """registry_cli register escribe la KEK en ASCII (2.3)."""
    data = tmp_path / "prov"
    monkeypatch.setenv("PROV_DATA_DIR", str(data))
    monkeypatch.setenv("REGISTRY_BACKEND", "file")
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "c1.kek"
    assert registry_cli_main(["register", "c1", "--out", str(out)]) == 0
    assert bytes.fromhex(out.read_text(encoding="ascii").strip())


def test_prov_client_lee_kek_con_encoding_explicito(tmp_path, capsys):
    """La CLI de provisión lee la KEK con encoding explícito ASCII (2.3): archivo ausente => 2."""
    code = prov_client_main(["--host", "127.0.0.1", "--port", "1", "--client-id", "c1",
                             "--kek-file", str(tmp_path / "c1.kek"), "--msg", "x"])
    assert code == 2  # error local de entrada (no 0, no 3)
    assert "no se pudo leer la KEK" in capsys.readouterr().err
    (tmp_path / "c1.kek").write_text("zz" * 32, encoding="ascii")  # hex inválido => también 2
    assert prov_client_main(["--host", "127.0.0.1", "--port", "1", "--client-id", "c1",
                             "--kek-file", str(tmp_path / "c1.kek"), "--msg", "x"]) == 2


def test_cpu_name_portable():
    """cpu_name() devuelve una cadena no vacía en cualquier SO sin leer rutas inexistentes (2.4)."""
    assert isinstance(cpu_name(), str) and cpu_name()


def test_esquema_csv_bench_sin_cambios():
    """El esquema del CSV del banco de pruebas no cambia (dependen los tests de bench)."""
    assert FIELDS == [
        "host", "cpu", "python", "prf", "scenario", "iters",
        "p50_us", "p95_us", "mean_us", "ops_per_s",
    ]


def test_estado_json_se_relee_con_utf8(tmp_path):
    """_read_state/get/list_objects usan encoding explícito UTF-8 (2.3)."""
    kms = MiniKms(tmp_path / "datos")
    kms.put("obj", bytes("secreto-ñ", "utf-8"))
    assert kms.get("obj") == bytes("secreto-ñ", "utf-8")
    assert [o["id"] for o in kms.list_objects()] == ["obj"]
    assert kms.status()["active_version"] == 1


def test_demo_local_py_existe_y_es_ejecutable():
    """La demo Python (reemplazo de la Bash) existe y tiene shebang (2.5)."""
    demo = Path(__file__).resolve().parents[1] / "scripts" / "demo_local.py"
    assert demo.is_file()
    assert demo.read_text(encoding="utf-8").startswith("#!")
    assert "sys.executable" in demo.read_text(encoding="utf-8")
    assert sys.version_info >= (3, 10)