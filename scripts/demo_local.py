#!/usr/bin/env python3
"""Demo local multiplataforma (MOD-2/2.5): Mini-KMS + provisión + AP WPA2 + proxy,
todo en loopback y datos temporales. Equivalente Python a scripts/demo_local.sh
(deprecado, se mantiene para el flujo WSL).

Uso:  python scripts/demo_local.py   (o: make demo-local-py)
No requiere Bash ni binarios externos específicos de SO: usa sys.executable,
subprocess.Popen, tempfile.mkdtemp() y socket.create_connection().
"""
from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable  # mismo intérprete que ejecuta la demo (funciona en Windows/macOS/Linux)
HOST = "127.0.0.1"
PROCS: list[tuple[int, subprocess.Popen]] = []
TMP: Path | None = None
IS_WINDOWS = os.name == "nt"


def ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def fail(msg: str) -> None:
    print(f"  [FALLO] {msg}", file=sys.stderr)
    sys.exit(1)


def cleanup() -> None:
    """Termina los procesos hijos y borra el directorio temporal."""
    global PROCS
    for _pid, proc in PROCS:
        if proc.poll() is None:
            try:
                if IS_WINDOWS:
                    proc.terminate()  # en Windows no existe SIGTERM; terminate() es el equivalente
                else:
                    proc.send_signal(signal.SIGTERM)
            except OSError:
                pass
    for _pid, proc in PROCS:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    PROCS = []
    if TMP is not None and TMP.exists():
        shutil.rmtree(TMP, ignore_errors=True)


def env_for(tmp: Path) -> dict[str, str]:
    """Entorno de la demo (mismos valores que demo_local.sh), sin tocar el entorno del shell."""
    # La PRF seleccionada por el banco de pruebas (si existe) se respeta; si no, hmac-sha256.
    prf = "hmac-sha256"
    selected = ROOT / "config" / "selected_prf.env"
    if selected.is_file():
        for line in selected.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("PRF_NAME="):
                prf = line.split("=", 1)[1].strip() or prf
    return {
        "PYTHONPATH": str(ROOT / "src"),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PRF_NAME": prf,
        "KMS_DATA_DIR": str(tmp / "kms"),
        "KMS_TOKEN": "demo-token",
        "KMS_PORT": "19001",
        "KMS_HOST": HOST,
        "PROV_DATA_DIR": str(tmp / "prov"),
        "PROV_PORT": "19002",
        "REGISTRY_BACKEND": "envelope",
        "WPA_PASSPHRASE": "frase de demostracion",
        "WPA_SSID": "KmsLab",
        "WPA_PORT": "19003",
        "WPA_HOST": HOST,
        "WPA_PRF": "hmac-sha1",
        "LOG_LEVEL": "WARNING",
    }


def start(args: list[str], env: dict[str, str], **kwargs) -> subprocess.Popen:
    """Arranca un proceso con sys.executable y lo registra para el cleanup."""
    proc = subprocess.Popen(
        [PY, *args],
        cwd=ROOT,
        env={**os.environ, **env},
        stdout=subprocess.DEVNULL if kwargs.pop("quiet", False) else None,
        stderr=subprocess.DEVNULL if kwargs.pop("quiet_err", False) else None,
        **kwargs,
    )
    PROCS.append((proc.pid, proc))
    return proc


def wait_port(port: int, timeout: float = 10.0) -> None:
    """Espera (sin Bash) a que un puerto local acepte conexiones."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection((HOST, port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    fail(f"el puerto {port} no abrió")


def run_cli(args: list[str], env: dict[str, str], *, quiet_err: bool = False) -> subprocess.CompletedProcess:
    """Ejecuta una CLI del paquete y devuelve su CompletedProcess (stdout siempre capturado)."""
    return subprocess.run(
        [PY, *args],
        cwd=ROOT,
        env={**os.environ, **env},
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL if quiet_err else subprocess.PIPE,
        timeout=60,
    )


def main() -> int:
    global TMP
    TMP = Path(tempfile.mkdtemp(prefix="kmssuite-demo-"))
    env = env_for(TMP)
    try:
        print(f"== Arrancando servicios (PRF_NAME={env['PRF_NAME']}) ==")
        reg = run_cli(["-m", "kmssuite.prov.registry_cli", "register", "c1", "--out", str(TMP / "c1.kek")], env)
        if reg.returncode != 0:
            fail(f"registro del cliente c1: {reg.stderr.decode('utf-8', 'replace').strip()}")
        start(["-m", "kmssuite.kms.server"], env)
        start(["-m", "kmssuite.prov.server"], env)
        start(["-m", "kmssuite.wpa.ap"], env)
        start(["-m", "kmssuite.tools.tamper_proxy", "--listen", "19102", "--target", f"{HOST}:19002", "--mode", "flip"], env, quiet=True)
        for port in (19001, 19002, 19003, 19102):
            wait_port(port)
        ok("4 puertos escuchando")

        print("== Mini-KMS: cifrado por sobres y rotación ==")
        inp = TMP / "in.txt"
        payload = f"contenido secreto {int(time.time())}\n".encode()
        inp.write_bytes(payload)
        if run_cli(["-m", "kmssuite.kms.cli", "put", "in.txt", str(inp)], env).returncode != 0:
            fail("put del Mini-KMS")
        ok("put (cifrado)")
        if run_cli(["-m", "kmssuite.kms.cli", "rotate"], env).returncode != 0:
            fail("rotación de KEK")
        status = run_cli(["-m", "kmssuite.kms.cli", "status"], env).stdout.decode("utf-8", "replace")
        if "'active_version': 2" not in status:
            fail("la KEK no llegó a la versión 2")
        ok("rotación de KEK a v2")
        outp = TMP / "out.txt"
        if run_cli(["-m", "kmssuite.kms.cli", "get", "in.txt", str(outp)], env).returncode != 0:
            fail("get tras rotar")
        if outp.read_bytes() != payload:
            fail("get tras rotar no devolvió el original")
        ok("get tras rotar devuelve el original")
        blob = (TMP / "kms" / "objects" / "in.txt.bin").read_bytes()
        if blob and payload[:16] not in blob:
            ok("el archivo en disco está cifrado")
        else:
            fail("el archivo en disco no está cifrado")

        print("== Provisión de claves ==")
        direct = run_cli(["-m", "kmssuite.prov.client", "--host", HOST, "--port", "19002", "--client-id", "c1",
                          "--kek-file", str(TMP / "c1.kek"), "--msg", "hola"], env)
        if direct.returncode != 0 or b"ECO: hola" not in direct.stdout:
            fail("sesión directa")
        ok("sesión AES-GCM directa")
        tampered = run_cli(["-m", "kmssuite.prov.client", "--host", HOST, "--port", "19102", "--client-id", "c1",
                            "--kek-file", str(TMP / "c1.kek"), "--msg", "hola"], env, quiet_err=True)
        if tampered.returncode != 3:
            fail(f"la alteración no se rechazó (código {tampered.returncode})")
        ok("clave alterada => RECHAZADA (código 3)")

        print("== Handshake tipo WPA2 ==")
        good = run_cli(["-m", "kmssuite.wpa.supplicant"], env, quiet_err=True)
        if good.returncode != 0 or b"HANDSHAKE OK" not in good.stdout:
            fail("handshake con la passphrase correcta")
        ok("handshake con la passphrase correcta")
        bad_env = {**env, "WPA_PASSPHRASE": "otra frase distinta"}
        bad = run_cli(["-m", "kmssuite.wpa.supplicant"], bad_env, quiet_err=True)
        if bad.returncode != 3:
            fail(f"passphrase incorrecta no falló (código {bad.returncode})")
        ok("passphrase incorrecta => handshake FALLIDO (código 3)")

        print()
        print("DEMO LOCAL: TODO OK")
        return 0
    except subprocess.TimeoutExpired:
        fail("una operación superó el tiempo máximo (¿servicio colgado?)")
    finally:
        cleanup()


if __name__ == "__main__":
    sys.exit(main())