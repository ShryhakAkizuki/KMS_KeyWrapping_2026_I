import socket
import threading

import pytest
from kmssuite.common.framing import b64d, b64e, recv_msg, send_msg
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
    assert not verify_mic(kck, 3, 3, b"cuerpo", mic)
    assert not verify_mic(kck, 2, 2, b"cuerpo", mic)


def test_gtk_alterada_en_msg3_es_rechazada_por_el_suplicante():
    pmk = derive_pmk("frase-secreta-123", "KmsLab")
    ap_sock, mitm_a = socket.socketpair()
    mitm_b, sta_sock = socket.socketpair()
    for s in (ap_sock, mitm_a, mitm_b, sta_sock):
        s.settimeout(5)

    def mitm():
        try:
            send_msg(mitm_b, recv_msg(mitm_a))
            send_msg(mitm_a, recv_msg(mitm_b))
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
