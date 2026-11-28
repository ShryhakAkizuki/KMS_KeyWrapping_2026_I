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
