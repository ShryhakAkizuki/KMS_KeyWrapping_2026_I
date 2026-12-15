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
common/config.py: DEPRECCADO (MOD-1): usar settings.py. env(name,default=None,required=False)->str|None ; env_int(name,default)->int
common/settings.py: ConfigError ; Settings(component,values={},source=None){get(name,default=None),require(name,hint=None)}
                    DEFAULTS ; REQUIRED ; PRF_NAMES ; REGISTRY_BACKENDS
                    load_settings(component)->Settings   # component: kms|prov|wpa|client
                    required_fields(component)->tuple[str,...]
                    Precedencia: defaults < TOML (KMSSUITE_CONFIG|./kmssuite.toml|config/kmssuite.toml) < env
common/fsutil.py: atomic_write(path,data,mode=0o600)->None
```

## Mini-KMS

```text
kms/core.py: KmsError ; MiniKms(data_dir,prf_name="hmac-sha256",drbg=None)
             put(obj_id,data,overwrite=False)->str ; get(obj_id)->bytes
             list_objects()->list[dict] ; rotate()->int ; rewrap_pending()->int
             status()->dict ; active_version
kms/server.py: make_handler(kms,token) ; main()  # ConfigError -> salida 4
kms/client.py: KmsRemoteError ; KmsClient(host,port,token,timeout=30.0)
              KmsClient.from_env()  # usa load_settings("client") ; put(id,data,overwrite=False)->str
              get(id)->bytes ; rotate()->int ; list()->list[dict] ; status()->dict
kms/cli.py: main(argv=None)->int  # 0 ok, 2 error remoto/uso, 4 configuración inválida
```

## Provisión

```text
prov/proto.py: CLIENT_ID_RE ; SESSION_LABEL ; session_aad(sid,direction(b"C"|b"S"),counter)->bytes
prov/registry.py: FileStorage(path){read()->bytes|None,write(bytes)}
                  EnvelopeStorage(data_dir,prf_name="hmac-sha256"){read(),write(bytes),.kms:MiniKms}
                  Registry(storage,drbg=None){register(id)->kek,get(id)->bytes|None,list_ids()}
                  storage_from_settings(settings)->FileStorage|EnvelopeStorage  # MOD-1
                  storage_from_env() DEPRECCADO: usar storage_from_settings(load_settings("prov"))
prov/server.py: make_handler(registry,prf_name,drbg=None) ; main()  # ConfigError -> salida 4
prov/client.py: KeyRejected ; talk(host,port,client_id,kek,messages:list[bytes])->(replies,session_key)
                main(argv=None)->int (0 success, 2 local input error, 3 rejected)
prov/registry_cli.py: main(argv=None)->int ; commands register ID --out FILE | list
                      # 0 ok, 2 error de uso, 4 configuración inválida
```

## WPA2 educativo, herramientas y benchmark

```text
wpa/handshake.py: HandshakeError ; Ptk(kck,kek,tk) ; HandshakeResult(ptk,gtk)
                  derive_pmk(passphrase,ssid)->32B ; mac_bytes("aa:bb:..")->6B
                  derive_ptk(pmk,aa,spa,anonce,snonce,prf_name="hmac-sha1")->Ptk
                  compute_mic(kck,msg_no,rc,body)->16B ; verify_mic(kck,msg_no,rc,body,mic)->bool
                  run_authenticator(sock,pmk,aa,spa,prf_name="hmac-sha1",gtk=None,drbg=None)->HandshakeResult
                  run_supplicant(sock,pmk,aa,spa,prf_name="hmac-sha1",drbg=None)->HandshakeResult
wpa/ap.py: make_handler(pmk,aa,spa,prf_name) ; main()  # ConfigError -> salida 4
wpa/supplicant.py: main(argv=None)->int (0 éxito, 3 handshake fallido, 4 configuración inválida)
tools/tamper_proxy.py: make_handle((host,port),mode)->handle ; tamper(msg,mode)->dict ; main()
                       modes: log|pass|flip
tools/pcap_scan.py: key_leaks(data:bytes,key:bytes)->list[str] ; main()
bench/run_bench.py: SCENARIOS ; measure(fn,iters,warmup,rounds)->(p50_us,p95_us,mean_us)
                    run(out_dir,iters=20000,rounds=3)->Path ; main()
bench/report.py: load_rows(dir)->list[dict] ; analyze(rows,include_legacy=False)
                 ->{recommended,wins,totals,p50}
                 render_markdown(rows,result,include_legacy)->str ; main()
```

## Capa de aplicación y GUI web (MOD-4 / MOD-4b)

```text
core/service.py: InputError ; AppServices(kms_settings=None,prov_settings=None,wpa_settings=None,client_settings=None)
                 kms()->KmsClient|MiniKms  # KmsClient si la config define host; si no, MiniKms local
                 put(id,data,overwrite=False)->str ; get(id)->bytes ; rotate()->int
                 list_objects()->list[dict] ; status()->dict
                 registry()->Registry ; register_client(id)->bytes ; list_clients()->list[str]
                 wpa_handshake_local(passphrase=None,ssid=None,ap_mac=None,sta_mac=None,prf_name=None)->WpaLocalResult
                 wpa_handshake_local_fail(passphrase,ssid=None)->None  # el AP debe rechazar
                 validate_obj_id(id) ; validate_client_id(id) ; validate_passphrase(frase) ; validate_mac(mac)
                 WpaLocalResult(kck,kek,tk,gtk)
                 # No lee os.environ: recibe Settings explícitos o load_settings(). CLI, GUI y servicios la consumen igual.
gui_web/app.py: create_app(services=None)->FastAPI  # factory con la fachada inyectada
                main(host="127.0.0.1",port=8000)->None  # arranca Uvicorn
                # Rutas: GET / (panel), POST /kms/{put,get,rotate,list}, POST /prov/{register,list},
                #        POST /wpa/handshake, POST /wpa/handshake-fail, GET /health
                # Errores mapeados a fragmentos HTML con acción sugerida (es). Sin reglas de negocio propias.
gui_web/__main__.py: main()->int  # python -m kmssuite.gui_web [--host H --port P]
kms/cli.py: main(argv=None)->int  # sin cambios de firma; usa AppServices (4.3)
prov/registry_cli.py: main(argv=None)->int  # sin cambios de firma; usa AppServices (4.3)
```

> **MOD-4b:** la GUI Tkinter de MOD-4 (`kmssuite.gui`) fue **reemplazada** por la
> GUI web `kmssuite.gui_web` (FastAPI + Jinja2 + HTMX) a petición del usuario.
> Ambas consumen la misma `AppServices`; no hay lógica de negocio duplicada.
