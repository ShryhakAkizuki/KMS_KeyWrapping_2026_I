# Contrato de funciones públicas

Las longitudes indicadas en bytes son parte del contrato de esta implementación.

## Primitivas comunes

```text
common/drbg.py: HmacDrbg(seed=None, personalization=b""){generate(n, additional=b"")->bytes, reseed(entropy=None, additional=b"")}
                get_drbg()->HmacDrbg ; random_bytes(n)->bytes
common/keywrap.py: IntegrityError ; wrap_key(kek,key)->bytes ; unwrap_key(kek,wrapped)->bytes
common/aead.py: seal(key,plaintext,aad=b"")->bytes ; open_sealed(key,blob,aad=b"")->bytes
common/prf.py: PRFS ; derive(name,key,label,context,length)->bytes
common/framing.py: MAX_FRAME ; b64e(data)->str ; b64d(text)->bytes
                   send_msg(sock,obj)->None ; recv_exact(sock,n)->bytes ; recv_msg(sock)->dict
common/server.py: make_server(host,port,handle,timeout=30.0) ; serve_forever(host,port,handle)->None
common/config.py: env(name,default=None,required=False)->str|None ; env_int(name,default)->int
common/fsutil.py: atomic_write(path,data,mode=0o600)->None
```

## Mini-KMS

```text
kms/core.py: KmsError ; MiniKms(data_dir,prf_name="hmac-sha256",drbg=None)
             put(obj_id,data,overwrite=False)->str ; get(obj_id)->bytes
             list_objects()->list[dict] ; rotate()->int ; rewrap_pending()->int
             status()->dict ; active_version
kms/server.py: make_handler(kms,token) ; main()
kms/client.py: KmsRemoteError ; KmsClient(host,port,token,timeout=30.0)
              KmsClient.from_env() ; put(id,data,overwrite=False)->str ; get(id)->bytes
              rotate()->int ; list()->list[dict] ; status()->dict
kms/cli.py: main(argv=None)->int
```

## Provisión

```text
prov/proto.py: CLIENT_ID_RE ; SESSION_LABEL ; session_aad(sid,direction(b"C"|b"S"),counter)->bytes
prov/registry.py: FileStorage(path){read()->bytes|None,write(bytes)}
                  EnvelopeStorage(data_dir,prf_name="hmac-sha256"){read(),write(bytes),.kms:MiniKms}
                  Registry(storage,drbg=None){register(id)->kek,get(id)->bytes|None,list_ids()}
                  storage_from_env() accepts REGISTRY_BACKEND=file|envelope
prov/server.py: make_handler(registry,prf_name,drbg=None) ; main()
prov/client.py: KeyRejected ; talk(host,port,client_id,kek,messages:list[bytes])->(replies,session_key)
                main(argv=None)->int (0 success, 2 local input error, 3 rejected)
prov/registry_cli.py: main(argv=None)->int ; commands register ID --out FILE | list
```

## WPA2 educativo, herramientas y benchmark

```text
wpa/handshake.py: HandshakeError ; Ptk(kck,kek,tk) ; HandshakeResult(ptk,gtk)
                  derive_pmk(passphrase,ssid)->32B ; mac_bytes("aa:bb:..")->6B
                  derive_ptk(pmk,aa,spa,anonce,snonce,prf_name="hmac-sha1")->Ptk
                  compute_mic(kck,msg_no,rc,body)->16B ; verify_mic(kck,msg_no,rc,body,mic)->bool
                  run_authenticator(sock,pmk,aa,spa,prf_name="hmac-sha1",gtk=None,drbg=None)->HandshakeResult
                  run_supplicant(sock,pmk,aa,spa,prf_name="hmac-sha1",drbg=None)->HandshakeResult
wpa/ap.py: make_handler(pmk,aa,spa,prf_name) ; main()
wpa/supplicant.py: main(argv=None)->int (0 success, 3 handshake failure)
tools/tamper_proxy.py: make_handle((host,port),mode)->handle ; tamper(msg,mode)->dict ; main()
                       modes: log|pass|flip
tools/pcap_scan.py: key_leaks(data:bytes,key:bytes)->list[str] ; main()
bench/run_bench.py: SCENARIOS ; measure(fn,iters,warmup,rounds)->(p50_us,p95_us,mean_us)
                    run(out_dir,iters=20000,rounds=3)->Path ; main()
bench/report.py: load_rows(dir)->list[dict] ; analyze(rows,include_legacy=False)
                 ->{recommended,wins,totals,p50}
                 render_markdown(rows,result,include_legacy)->str ; main()
```
