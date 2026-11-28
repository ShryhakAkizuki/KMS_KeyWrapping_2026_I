# Contrato de funciones públicas

## prov
prov/proto.py: `CLIENT_ID_RE`; `SESSION_LABEL`; `session_aad(sid, direction(b"C"|b"S"), counter)->bytes`

prov/registry.py: `FileStorage(path){read()->bytes|None, write(bytes)}`; `Registry(storage, drbg=None){register(id)->kek, get(id)->bytes|None, list_ids()}`; `storage_from_env()`

prov/server.py: `make_handler(registry, prf_name, drbg=None)`; `main()`

prov/client.py: `class KeyRejected`; `talk(host, port, client_id, kek, messages:list[bytes])->(replies, session_key)`; `main(argv)->int (0 ok, 3 rechazada)`

prov/registry_cli.py: `main(argv)`; comandos `register ID --out F` | `list`

## prov/tools
tools/tamper_proxy.py: `make_handle((host,port), mode)->handle`; `tamper(msg, mode)->dict`; `main()`; modos `log|pass|flip`

tools/pcap_scan.py: `key_leaks(data:bytes, key:bytes)->list[str]`; `main()`; uso `python -m kmssuite.tools.pcap_scan FILE HEXKEY`
