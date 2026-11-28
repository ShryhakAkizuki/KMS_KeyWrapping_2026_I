# Contrato de funciones públicas

## wpa
wpa/handshake.py: `class HandshakeError`; `Ptk(kck,kek,tk)`; `HandshakeResult(ptk,gtk)`

`derive_pmk(passphrase, ssid)->32B`; `mac_bytes("aa:bb:..")->6B`; `derive_ptk(pmk,aa,spa,anonce,snonce,prf_name="hmac-sha1")->Ptk`

`compute_mic(kck,msg_no,rc,body)->16B`; `verify_mic(kck,msg_no,rc,body,mic)->bool`

`run_authenticator(sock,pmk,aa,spa,prf_name="hmac-sha1",gtk=None,drbg=None)->HandshakeResult`

`run_supplicant(sock,pmk,aa,spa,prf_name="hmac-sha1",drbg=None)->HandshakeResult`

wpa/ap.py: `make_handler(pmk,aa,spa,prf_name)`; `main()`

wpa/supplicant.py: `main(argv)->int (0 ok, 3 fallo)`
