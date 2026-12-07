# Rulare reală pe Windows

Captură: [ssi-local.pcapng](ssi-local.pcapng) · rezultate: [run.json](run.json) ·
jurnal de captură: [dumpcap.txt](dumpcap.txt).

- Data: 16 noiembrie 2026, circa 11:07:39 (Europe/Bucharest; în JSON: 09:07:39 UTC).
- Adaptor: `\Device\NPF_Loopback` (Adapter for loopback traffic capture).
- Filtru de captură: `ip and src host 127.0.0.1 and dst host 127.0.0.1 and tcp and (port 5000 or port 5443)`.
- Dumpcap: 139 pachete, 0 pierderi raportate. Analiză: TShark 4.6.9.
- SHA-256: `865cd2202f84ba9800df009190ec67a42a64a5b932e827d901fe9700cc444d2e`.

| Pas | TCP stream / sursă | TLS stream / sursă |
|---|---|---|
| Pornire legitimă | 0 / 60367 | 5 / 60372 |
| Resetare | 1 / 60368 | 6 / 60373 |
| Citire înainte | 2 / 60369 | 7 / 60374 |
| Client fără certificat | 3 / 60370 | 8 / 60375 |
| Citire după | 4 / 60371 | 9 / 60376 |

În fluxul 3, Follow TCP Stream afișează `{"command":"set_pump","value":true}`
și răspunsul cu `"ok":true` și `"pump":true`. În fluxul 5, cadrul 58 conține
ServerHello cu Supported Version `0x0304` și suita `0x1302`
(`TLS_AES_256_GCM_SHA384`). Follow TCP Stream pe fluxul 5 a afișat date binare
și metadate TLS, fără comanda JSON; pe 5443, filtrul de text de mai jos nu a avut
rezultate.

Fluxul 8 (SYN la cadrul 103) se corelează prin portul sursă 60375 cu evenimentul
`authentication_failed` din audit #17: `PEER_DID_NOT_RETURN_A_CERTIFICATE`.
Auditul nu atribuie identitate și nu înregistrează o comandă procesată în acea
conexiune. Citirile legitime ale pompei TLS înainte și după tentativă indică
`false`; la TCP citirea trece de la `false` la `true`.

Comenzi pentru a reface verificarea (din acest director, cu `tshark` în PATH):

```text
tshark -n -r ssi-local.pcapng -q -z follow,tcp,ascii,3
tshark -n -r ssi-local.pcapng -d tcp.port==5443,tls -Y "tls.handshake.type == 2 && tls.handshake.extensions.supported_version == 0x0304" -T fields -e frame.number -e tcp.stream -e tls.handshake.ciphersuite
tshark -n -r ssi-local.pcapng -q -z follow,tcp,ascii,5
```

În bara Wireshark, `tcp.port == 5443 && (tcp contains "set_pump" || tcp contains "get_status")`
nu afișează pachete în această captură. Căutarea de text este un control
suplimentar; evaluarea se bazează și pe decodarea TLS și pe fluxul reasamblat.
Imaginile pentru raport se fac în Wireshark, după pașii din [modelul de raport](../../REPORT.md).
