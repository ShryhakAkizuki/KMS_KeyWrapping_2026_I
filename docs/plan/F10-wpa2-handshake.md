# F10 — Handshake tipo WPA2 (4 vías)

**Lee:** AGENTS.md, docs/ARCHITECTURE.md, firmas de `docs/API.md`. **Prerrequisitos:** F02–F05.
**Objetivo:** AP (autenticador) y cliente (suplicante) parten de la misma PMK, derivan la PTK con la PRF, se autentican con MIC y el AP reparte la GTK envuelta con la KEK de la PTK.

## Flujo (copia del diagrama de las slides)
```
Ambos parten de PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)
AP  → STA  msg1  {rc:1, anonce}
STA: deriva PTK = PRF(PMK, "Pairwise key expansion", min(AA,SPA)‖max(AA,SPA)‖min(AN,SN)‖max(AN,SN), 48)
     KCK = PTK[0:16]   KEK = PTK[16:32]   TK = PTK[32:48]
STA → AP   msg2  {rc:1, snonce, mic}            MIC = HMAC-SHA1(KCK, msg_no‖rc(8B)‖cuerpo)[:16], cuerpo = snonce
AP: deriva PTK y verifica MIC (si falla: abortar)
AP  → STA  msg3  {rc:2, anonce, wrapped_gtk, mic}   wrapped_gtk = KeyWrap(KEK, GTK de 16 B); cuerpo = anonce‖wrapped_gtk
STA: verifica MIC, rc3 > rc1 y mismo ANonce; unwrap(KEK) (verifica ICV) e instala GTK
STA → AP   msg4  {rc:2, mic}                     cuerpo = b""
```
Todo binario va en base64. Direcciones MAC simuladas como texto `aa:bb:cc:00:00:01` (AP) y `aa:bb:cc:00:00:02` (STA).

## Archivos (cópialos tal cual)

```python
# FILE: src/kmssuite/wpa/handshake.py
"""Núcleo del handshake tipo WPA2: derivación de PMK/PTK, MIC y máquinas de estado AP/STA."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from kmssuite.common.drbg import HmacDrbg, get_drbg
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.keywrap import IntegrityError, unwrap_key, wrap_key
from kmssuite.common.prf import derive

PTK_LABEL = b"Pairwise key expansion"


class HandshakeError(Exception):
    """El handshake falló y se abortó (MIC/ICV inválido, mensaje fuera de orden...)."""


@dataclass(frozen=True)
class Ptk:
    kck: bytes
    kek: bytes
    tk: bytes


@dataclass(frozen=True)
class HandshakeResult:
    ptk: Ptk
    gtk: bytes


def derive_pmk(passphrase: str, ssid: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)


def mac_bytes(mac: str) -> bytes:
    raw = bytes.fromhex(mac.replace(":", ""))
    if len(raw) != 6:
        raise ValueError("MAC inválida")
    return raw


def derive_ptk(pmk: bytes, aa: bytes, spa: bytes, anonce: bytes, snonce: bytes, prf_name: str = "hmac-sha1") -> Ptk:
    data = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
    raw = derive(prf_name, pmk, PTK_LABEL, data, 48)
    return Ptk(kck=raw[:16], kek=raw[16:32], tk=raw[32:48])


def compute_mic(kck: bytes, msg_no: int, replay_counter: int, body: bytes) -> bytes:
    data = bytes([msg_no]) + replay_counter.to_bytes(8, "big") + body
    return hmac.new(kck, data, hashlib.sha1).digest()[:16]


def verify_mic(kck: bytes, msg_no: int, replay_counter: int, body: bytes, mic: bytes) -> bool:
    return hmac.compare_digest(compute_mic(kck, msg_no, replay_counter, body), mic)


def _expect(msg: dict, number: int) -> None:
    if msg.get("msg") != number:
        raise HandshakeError(f"se esperaba el mensaje {number}, llegó {msg.get('msg')!r}")


def run_authenticator(sock, pmk: bytes, aa: bytes, spa: bytes, prf_name: str = "hmac-sha1",
                      gtk: bytes | None = None, drbg: HmacDrbg | None = None) -> HandshakeResult:
    """Lado AP. Lanza HandshakeError si algo falla."""
    drbg = drbg or get_drbg()
    anonce = drbg.generate(32)
    gtk = gtk or drbg.generate(16)
    try:
        send_msg(sock, {"msg": 1, "rc": 1, "anonce": b64e(anonce)})
        m2 = recv_msg(sock)
        _expect(m2, 2)
        snonce, mic2 = b64d(m2["snonce"]), b64d(m2["mic"])
        if m2["rc"] != 1:
            raise HandshakeError("replay counter inválido en msg2")
        ptk = derive_ptk(pmk, aa, spa, anonce, snonce, prf_name)
        if not verify_mic(ptk.kck, 2, 1, snonce, mic2):
            raise HandshakeError("MIC inválido en msg2 (¿PMK/passphrase distinta?)")
        wrapped = wrap_key(ptk.kek, gtk)
        body3 = anonce + wrapped
        send_msg(sock, {"msg": 3, "rc": 2, "anonce": b64e(anonce), "wrapped_gtk": b64e(wrapped),
                        "mic": b64e(compute_mic(ptk.kck, 3, 2, body3))})
        m4 = recv_msg(sock)
        _expect(m4, 4)
        if m4["rc"] != 2 or not verify_mic(ptk.kck, 4, 2, b"", b64d(m4["mic"])):
            raise HandshakeError("MIC inválido en msg4")
    except (KeyError, ValueError, TypeError) as exc:
        raise HandshakeError(f"mensaje mal formado: {type(exc).__name__}") from exc
    return HandshakeResult(ptk=ptk, gtk=gtk)


def run_supplicant(sock, pmk: bytes, aa: bytes, spa: bytes, prf_name: str = "hmac-sha1",
                   drbg: HmacDrbg | None = None) -> HandshakeResult:
    """Lado cliente. Lanza HandshakeError si algo falla."""
    drbg = drbg or get_drbg()
    try:
        m1 = recv_msg(sock)
        _expect(m1, 1)
        anonce, rc1 = b64d(m1["anonce"]), int(m1["rc"])
        snonce = drbg.generate(32)
        ptk = derive_ptk(pmk, aa, spa, anonce, snonce, prf_name)
        send_msg(sock, {"msg": 2, "rc": rc1, "snonce": b64e(snonce),
                        "mic": b64e(compute_mic(ptk.kck, 2, rc1, snonce))})
        m3 = recv_msg(sock)
        _expect(m3, 3)
        rc3, anonce3 = int(m3["rc"]), b64d(m3["anonce"])
        wrapped, mic3 = b64d(m3["wrapped_gtk"]), b64d(m3["mic"])
        if rc3 <= rc1:
            raise HandshakeError("replay counter no creciente en msg3")
        if anonce3 != anonce:
            raise HandshakeError("ANonce cambió entre msg1 y msg3")
        if not verify_mic(ptk.kck, 3, rc3, anonce3 + wrapped, mic3):
            raise HandshakeError("MIC inválido en msg3")
        try:
            gtk = unwrap_key(ptk.kek, wrapped)
        except IntegrityError as exc:
            raise HandshakeError("ICV inválido al desenvolver la GTK") from exc
        send_msg(sock, {"msg": 4, "rc": rc3, "mic": b64e(compute_mic(ptk.kck, 4, rc3, b""))})
    except (KeyError, ValueError, TypeError) as exc:
        raise HandshakeError(f"mensaje mal formado: {type(exc).__name__}") from exc
    return HandshakeResult(ptk=ptk, gtk=gtk)
```

```python
# FILE: src/kmssuite/wpa/ap.py
"""AP (autenticador). Variables: WPA_PASSPHRASE, WPA_SSID, WPA_AP_MAC, WPA_STA_MAC, WPA_PORT, WPA_BIND, WPA_PRF."""
from __future__ import annotations

import logging

from kmssuite.common.config import env, env_int
from kmssuite.common.server import serve_forever
from kmssuite.wpa.handshake import HandshakeError, derive_pmk, mac_bytes, run_authenticator

log = logging.getLogger("kmssuite.wpa.ap")


def make_handler(pmk: bytes, aa: bytes, spa: bytes, prf_name: str):
    def handle(sock, addr):
        try:
            res = run_authenticator(sock, pmk, aa, spa, prf_name)
        except HandshakeError as exc:
            log.warning("handshake con %s FALLÓ: %s", addr, exc)
            return
        log.info("handshake con %s OK: PTK y GTK instaladas (GTK %d B)", addr, len(res.gtk))

    return handle


def main() -> None:
    logging.basicConfig(level=env("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(message)s")
    pmk = derive_pmk(env("WPA_PASSPHRASE", required=True), env("WPA_SSID", "KmsLab"))
    aa = mac_bytes(env("WPA_AP_MAC", "aa:bb:cc:00:00:01"))
    spa = mac_bytes(env("WPA_STA_MAC", "aa:bb:cc:00:00:02"))
    serve_forever(env("WPA_BIND", "0.0.0.0"), env_int("WPA_PORT", 9003),
                  make_handler(pmk, aa, spa, env("WPA_PRF", "hmac-sha1")))


if __name__ == "__main__":
    main()
```

```python
# FILE: src/kmssuite/wpa/supplicant.py
"""Cliente (suplicante). Uso: python -m kmssuite.wpa.supplicant --host H  (mismas variables WPA_* que el AP)"""
from __future__ import annotations

import argparse
import socket
import sys

from kmssuite.common.config import env, env_int
from kmssuite.wpa.handshake import HandshakeError, derive_pmk, mac_bytes, run_supplicant


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=env("WPA_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=env_int("WPA_PORT", 9003))
    args = ap.parse_args(argv)
    pmk = derive_pmk(env("WPA_PASSPHRASE", required=True), env("WPA_SSID", "KmsLab"))
    aa = mac_bytes(env("WPA_AP_MAC", "aa:bb:cc:00:00:01"))
    spa = mac_bytes(env("WPA_STA_MAC", "aa:bb:cc:00:00:02"))
    try:
        with socket.create_connection((args.host, args.port), timeout=10) as sock:
            res = run_supplicant(sock, pmk, aa, spa, env("WPA_PRF", "hmac-sha1"))
    except (HandshakeError, ConnectionError, OSError) as exc:
        print(f"HANDSHAKE FALLIDO: {exc}", file=sys.stderr)
        return 3
    print(f"HANDSHAKE OK: PTK derivada (KCK/KEK/TK), GTK instalada ({len(res.gtk)} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

```python
# FILE: tests/test_wpa.py
import hashlib
import socket
import threading

import pytest
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
from kmssuite.common.keywrap import unwrap_key
from kmssuite.common.prf import PRFS
from kmssuite.wpa.handshake import (HandshakeError, compute_mic, derive_pmk, derive_ptk, mac_bytes,
                                    run_authenticator, run_supplicant, verify_mic)

AA, SPA = mac_bytes("aa:bb:cc:00:00:01"), mac_bytes("aa:bb:cc:00:00:02")


def run_pair(pmk_ap, pmk_sta, prf="hmac-sha1"):
    a, b = socket.socketpair()
    a.settimeout(5); b.settimeout(5)
    out = {}

    def ap():
        try:
            out["ap"] = run_authenticator(a, pmk_ap, AA, SPA, prf)
        except Exception as exc:
            out["ap_err"] = exc
        finally:
            a.close()

    t = threading.Thread(target=ap); t.start()
    try:
        out["sta"] = run_supplicant(b, pmk_sta, AA, SPA, prf)
    except Exception as exc:
        out["sta_err"] = exc
    finally:
        b.close()
    t.join()
    return out


def test_pmk_vector_ieee():
    assert derive_pmk("password", "IEEE").hex() == "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"


@pytest.mark.parametrize("prf", sorted(PRFS))
def test_handshake_ok_con_cada_prf(prf):
    pmk = derive_pmk("frase-secreta-123", "KmsLab")
    out = run_pair(pmk, pmk, prf)
    assert "ap_err" not in out and "sta_err" not in out
    assert out["ap"].ptk == out["sta"].ptk
    assert out["ap"].gtk == out["sta"].gtk and len(out["ap"].gtk) == 16
    p = out["ap"].ptk
    assert (len(p.kck), len(p.kek), len(p.tk)) == (16, 16, 16)


def test_passphrase_distinta_aborta():
    out = run_pair(derive_pmk("buena-passphrase", "S"), derive_pmk("mala-passphrase", "S"))
    assert isinstance(out["ap_err"], HandshakeError)
    assert "ap" not in out and "sta" not in out


def test_ptk_simetrica_respecto_al_orden():
    pmk = bytes(32)
    an, sn = b"A" * 32, b"B" * 32
    assert derive_ptk(pmk, AA, SPA, an, sn) == derive_ptk(pmk, SPA, AA, sn, an)


def test_mic_detecta_cambios():
    kck = bytes(16)
    mic = compute_mic(kck, 3, 2, b"cuerpo")
    assert verify_mic(kck, 3, 2, b"cuerpo", mic)
    assert not verify_mic(kck, 3, 2, b"cuerpO", mic)
    assert not verify_mic(kck, 3, 3, b"cuerpo", mic)    # otro replay counter
    assert not verify_mic(kck, 2, 2, b"cuerpo", mic)    # otro número de mensaje


def test_gtk_alterada_en_msg3_es_rechazada_por_el_suplicante():
    """Un atacante intermedio cambia un bit de wrapped_gtk (y no puede recalcular el MIC)."""
    pmk = derive_pmk("frase-secreta-123", "KmsLab")
    ap_sock, mitm_a = socket.socketpair()
    mitm_b, sta_sock = socket.socketpair()
    for s in (ap_sock, mitm_a, mitm_b, sta_sock):
        s.settimeout(5)

    def mitm():
        try:
            send_msg(mitm_b, recv_msg(mitm_a))                 # msg1
            send_msg(mitm_a, recv_msg(mitm_b))                 # msg2
            m3 = recv_msg(mitm_a)
            raw = bytearray(b64d(m3["wrapped_gtk"])); raw[0] ^= 1
            m3["wrapped_gtk"] = b64e(bytes(raw))
            send_msg(mitm_b, m3)
        except Exception:
            pass
        finally:
            mitm_a.close(); mitm_b.close()

    threading.Thread(target=mitm, daemon=True).start()
    threading.Thread(target=lambda: _quiet(run_authenticator, ap_sock, pmk, AA, SPA), daemon=True).start()
    with pytest.raises(HandshakeError, match="MIC inválido en msg3"):
        run_supplicant(sta_sock, pmk, AA, SPA)


def _quiet(fn, *a):
    try:
        fn(*a)
    except Exception:
        pass
```

## Verificación
```bash
.venv/bin/python -m pytest tests/test_wpa.py 2>&1 | tail -6
# manual con procesos reales:
export WPA_PASSPHRASE="frase-secreta-123" WPA_PORT=19003 WPA_HOST=127.0.0.1
.venv/bin/python -m kmssuite.wpa.ap & SP=$!; sleep 1
.venv/bin/python -m kmssuite.wpa.supplicant
WPA_PASSPHRASE="otra-frase-distinta" .venv/bin/python -m kmssuite.wpa.supplicant; echo "código: $?"
kill $SP
```
Debe imprimir `8 passed`; luego `HANDSHAKE OK ...`; y con la frase distinta `HANDSHAKE FALLIDO` y `código: 3`.

## Al terminar
Añade a `docs/API.md`:
```
wpa/handshake.py: class HandshakeError ; Ptk(kck,kek,tk) ; HandshakeResult(ptk,gtk)
                  derive_pmk(passphrase, ssid)->32B ; mac_bytes("aa:bb:..")->6B ; derive_ptk(pmk,aa,spa,anonce,snonce,prf_name="hmac-sha1")->Ptk
                  compute_mic(kck,msg_no,rc,body)->16B ; verify_mic(kck,msg_no,rc,body,mic)->bool
                  run_authenticator(sock,pmk,aa,spa,prf_name="hmac-sha1",gtk=None,drbg=None)->HandshakeResult
                  run_supplicant(sock,pmk,aa,spa,prf_name="hmac-sha1",drbg=None)->HandshakeResult
wpa/ap.py: make_handler(pmk,aa,spa,prf_name) ; main()      wpa/supplicant.py: main(argv)->int (0 ok, 3 fallo)
```
Marca F10 `[x]` y commit `F10: handshake wpa2`.
