# Captură Wireshark — laborator local

Exemplu real verificat: [captura Windows](evidence/wireshark-02/ssi-local.pcapng)
și [analiza fluxurilor](evidence/wireshark-02/OBSERVATIONS.md).

## Windows: de la pornire la fișierul de captură

**Interfața web:** deschide `Porneste_UI.bat` și urmează aceiași pași cu
**Pornește gateway-urile** și **Rulează analiza** în browser. Rezultatele și
porturile apar sub cardul demonstrației. Nu include portul HTTP 8765 în filtrul
de captură; comparația privește exclusiv conexiunile TCP/TLS 5000/5443.

1. Deschide **Wireshark** cu Npcap instalat. În lista de interfețe găsește
   **Adapter for loopback traffic capture**, numit uneori **Npcap Loopback Adapter**.
   Identificatorul Npcap este `\Device\NPF_Loopback`. Nu alege Ethernet, Wi-Fi sau
   un adaptor virtual cu nume asemănător: aplicația folosește `127.0.0.1`.
2. În **Capture → Options**, selectează **doar** adaptorul loopback. În câmpul
   **Capture filter**, pune:

   ```text
   ip and src host 127.0.0.1 and dst host 127.0.0.1 and tcp and (port 5000 or port 5443)
   ```

3. Deschide **Porneste_UI.bat**, apasă **Pornește gateway-urile** și debifează
   **Actualizare live** ca să elimini citirile periodice. Nu lansa serverele și
   din terminal în paralel.
4. Apasă **Start** în Wireshark **înainte** de a apăsa **Rulează analiza** în
   aplicație. Așteaptă rezultatul din **Rezultatele analizei**; cele două
   panouri trebuie să arate TCP **PORNITĂ** și TLS **OPRITĂ**. Fila **Securitate**
   afișează motivul respingerii TLS. Butonul lasă actualizarea live în
   pauză; o poți reactiva după captură.
5. Apasă **Stop** în Wireshark, apoi **File → Save As…** și alege un nume nou
   `.pcapng`. Păstrează și porturile sursă din rezultatul analizei sau fișierul JSON.

Dacă lista nu arată adaptorul, verifică instalarea Npcap și drepturile de captură
pentru contul local. `dumpcap -D` listează adaptoarele; nu copia un număr de
interfață de pe alt calculator sau dintr-o sesiune cu alte permisiuni.

## Alternativa din terminal

Cu UI și gateway-urile manuale închise, pornește captura în Wireshark, apoi rulează:

```powershell
.\.venv\Scripts\python.exe -m isra.demo --capture --evidence .\run-wireshark.json
```

Fișierul JSON este opțional și numele trebuie să fie nou. Scenariul pornește și
oprește gateway-urile, folosește PKI temporară și scrie **doar** rezultate, fără
chei. Congruența porturilor permite asocierea probelor cu fluxurile: **nu**
raporta porturi sursă sau numere de flux de la o captură diferită. Pe Ubuntu cu
mediul virtual activ, folosește `python -m isra.demo --capture --evidence run-wireshark.json`.

## Pregătire Ubuntu

```bash
sudo apt install wireshark
```

La instalare poți permite captura pentru utilizatori non-root; dacă ai ales această
opțiune, adaugă utilizatorul în grupul de captură:

```bash
sudo usermod -aG wireshark "$USER"
```

Ieși și reintră în sesiune pentru a aplica grupul. Dacă opțiunea de captură nu a
fost activată, folosește `sudo dpkg-reconfigure wireshark-common`. Nu rula interfața
grafică Wireshark ca root. În VM capturează în sistemul unde rulează aplicația.

1. Deschide Wireshark și selectează interfața **Loopback: lo**.
2. Folosește același filtru de captură de mai sus.
3. Pornește captura înainte de clienți, pentru a include handshake-ul TLS.
4. În browser apasă **Rulează analiza** sau folosește formula de terminal de mai sus.
5. Oprește captura și salvează fișierul `industrial-access.pcapng`.

## Secvența generată

Pentru fiecare mod, scenariul pornește pompa printr-o comandă legitimă
`{"command":"set_pump","value":true}`, apoi o oprește și citește starea de
referință. Clientul fără certificat încearcă aceeași pornire; operatorul verifică
din nou starea. Există cinci conexiuni per canal, una pentru fiecare pas.

| Verificare | TCP :5000 | TLS 1.3 + mTLS :5443 |
|---|---|---|
| Pornire legitimă | Acceptată | Acceptată; rol Operator confirmat |
| Stare înainte de tentativă | Oprită | Oprită |
| Tentativa fără certificat | Acceptată; canalul nu autentifică | Handshake respins; serverul nu execută comanda |
| Stare după tentativă | Pornită | Oprită |
| Ce vede observatorul pasiv | JSON, inclusiv comenzi și răspunsuri | Metadate, negociere și înregistrări criptate; JSON nedisponibil fără secrete de sesiune |

## Observații pentru comparație

| Experiment | Filtru de afișare | Ce documentezi |
|---|---|---|
| TCP în clar | `tcp.port == 5000` | JSON și comanda neautorizată vizibile |
| TLS | `tcp.port == 5443` | Handshake și date criptate |
| Handshake TLS | `tcp.port == 5443 && tls.handshake` | ClientHello, ServerHello, versiunea negociată |
| ServerHello TLS 1.3 | `tcp.port == 5443 && tls.handshake.type == 2 && tls.handshake.extensions.supported_version == 0x0304` | Versiunea selectată și suita criptografică |
| Un flux | `tcp.stream eq N` | N se ia din detaliile pachetului |

Pentru TCP, selectează un pachet și **Analyze → Follow → TCP Stream**. În modul
UTF-8/ASCII se văd comenzile `set_pump`, `get_status` și răspunsurile. Cei patru
octeți binari de lungime pot apărea ca puncte; în **Hex Dump** se disting de JSON.
Această demonstrație este injecția unei comenzi valide de la un expeditor fără
identitate verificată, nu modificarea pachetelor de către Wireshark.

Pentru a găsi **exact** tentativa din activitate, notează `PORT_SURSĂ` din rândul
corespunzător și identifică SYN-ul cu filtrul de afișare
`tcp.srcport == PORT_SURSĂ && tcp.dstport == 5000 && tcp.flags.syn == 1`.
Înlocuiește portul destinație cu 5443 pentru încercarea TLS. Click dreapta pe acel
pachet → **Follow → TCP Stream** sau copiază `tcp.stream` din detalii. După ce
închizi fereastra, revino la filtrul de afișare dorit.

Pentru 5443, dacă Wireshark nu recunoaște automat TLS, folosește **Analyze →
Decode As… → TLS** pentru portul TCP respectiv. În ServerHello inspectează extensia
`supported_versions`, unde versiunea selectată trebuie să fie TLS 1.3 (`0x0304`).
În fluxul legitim inspectează suita din ServerHello și înregistrările **Application
Data**. În TLS 1.3, tipul exterior Application Data poate include și mesaje
criptate de handshake; eticheta nu dovedește că o comandă a fost executată.
Câmpurile istorice de versiune din antet/legacy_version pot indica TLS 1.2 fără
ca negocierea efectivă să fie TLS 1.2.

Follow TCP Stream pe portul securizat arată înregistrări binare; comenzile JSON
nu sunt vizibile fără secretele de sesiune. Pentru clientul neautorizat compară
momentul conexiunii cu mesajul gateway-ului
`TLS handshake rejected: PEER_DID_NOT_RETURN_A_CERTIFICATE` și cu starea pompei
citită ulterior de clientul legitim.

În TLS 1.3, mesajele de certificat și multe alerte sunt criptate după ServerHello.
Captura singură nu dovedește motivul unei conexiuni închise. Un handshake TCP
reușit sau un apel `wrap_socket` reușit pe client nu înseamnă că serverul a acceptat
certificatul clientului; respingerea poate fi observată la prima operație I/O.
Folosește împreună captura, jurnalul serverului și verificarea stării.

Pentru RBAC, corelează portul sursă din flux, `peer_port` din auditul JSONL și
`authorization: denied` pentru Viewer. Handshake-ul reușește; refuzul este un
răspuns al aplicației, criptat în TLS. Pentru CRL, găsește după port și oră
`authentication_failed` cu `reason: certificate_revoked` și `verify_code: 23`.
În acest caz nu există o comandă executată. Nu interpreta un FIN sau RST izolat ca
dovadă a revocării.

Nu este activată exportarea secretelor TLS. Contextele proiectului sunt create
explicit și nu folosesc automat `SSLKEYLOGFILE`. Cheia RSA a serverului nu permite
decriptarea unei sesiuni TLS 1.3 în Wireshark. Pentru raport sunt suficiente
comparația cu TCP în clar și jurnalele; păstrează separat capturile și cheile.

## Dovezi pentru raport

- Captură Follow TCP Stream cu `set_pump` și răspunsul `pump: true`.
- Captură ServerHello cu `supported_versions: TLS 1.3`.
- Captură a datelor criptate pe 5443.
- Ieșirea clientului fără certificat, mesajul gateway-ului și `pump: false` citit
  după tentativă.
- Ieșirea clientului cu certificat valid și testele automate trecute.

Vezi [modelul de raport](REPORT.md) pentru locurile în care se introduc imaginile.

Referințe oficiale: [Follow Stream](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)
și [TLS, disecție și decriptare](https://wiki.wireshark.org/TLS). Pentru adaptorul
Windows: [Wireshark Loopback Capture](https://wiki.wireshark.org/CaptureSetup/Loopback).
