# Industrial Secure Remote Access (ISRA)

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![TLS](https://img.shields.io/badge/TLS-1.3-19764B)
![Authentication](https://img.shields.io/badge/Authentication-mTLS-19764B)
![Access control](https://img.shields.io/badge/Access%20control-RBAC-3566A8)
![Environment](https://img.shields.io/badge/Environment-Local%20Lab-lightgrey)

**Proiect universitar – Securitatea Sistemelor Informatice (SSI)**  
Tema: *Acces la distanță securizat pentru sisteme industriale*

ISRA este un laborator educațional care demonstrează diferența dintre o comunicație industrială TCP neprotejată și una securizată prin **TLS 1.3 cu autentificare mutuală (mTLS)**. Un centru de control monitorizează și comandă două instanțe independente ale unui proces industrial simulat: o pompă, un senzor de temperatură și un senzor de presiune.

Comunicațiile prin socket-uri, criptarea, verificarea certificatelor și controlul accesului sunt reale. Procesul fizic este simulat. Toate componentele rulează exclusiv pe `127.0.0.1`.

## Cuprins

- [Obiective și funcționalități](#obiective-și-funcționalități)
- [Arhitectură](#arhitectură)
- [Instalare și pornire](#instalare-și-pornire)
- [Utilizarea aplicației](#utilizarea-aplicației)
- [Demonstrație cu Wireshark](#demonstrație-cu-wireshark)
- [Mecanisme de securitate](#mecanisme-de-securitate)
- [Implementarea tehnică](#implementarea-tehnică)
- [Demonstrații din terminal](#demonstrații-din-terminal)
- [Teste automate](#teste-automate)
- [Structura proiectului](#structura-proiectului)
- [Depanare](#depanare)
- [Limitări și documentație](#limitări-și-documentație)

## Obiective și funcționalități

| Cerința temei | Implementare | Dovadă practică |
| --- | --- | --- |
| 1. Comunicație prin socket-uri | Client Python și gateway TCP | Pornirea, oprirea și citirea pompei |
| 2. Observarea traficului în clar | Protocol JSON peste TCP | Follow TCP Stream în Wireshark |
| 3. Configurarea unui canal securizat | TLS 1.3, mTLS și certificate X.509 | Control legitim pe portul 5443 |
| 4. Compararea vizibilității traficului | Același scenariu pe TCP și TLS | JSON lizibil versus înregistrări TLS criptate |
| 5. Blocarea accesului neautorizat | Certificat client obligatoriu și verificarea stării | Comandă acceptată pe TCP, respinsă pe mTLS |

Funcționalități suplimentare:

- Interfață web cu monitorizarea procesului, grafice și actualizare periodică.
- Roluri Operator și Viewer, cu permisiuni verificate la gateway.
- PKI locală: emitere, reînnoire, versionare și revocare de certificate.
- CRL semnată și reîncărcarea dinamică a politicii TLS.
- Validarea strictă a mesajelor JSON și limitarea resurselor.
- Scenarii automate de securitate, audit JSONL și corelare cu Wireshark.
- Teste unitare și de integrare.

## Arhitectură

```mermaid
flowchart TD
    UI["Browser: HTML / CSS / JavaScript"] <-->|"HTTP :8765"| WEB["Server web Python - web.py"]
    WEB <--> LAB["LabSession - lab.py"]
    LAB <-->|"TCP :5000 - JSON în clar"| PLAIN["Gateway TCP"]
    LAB <-->|"TCP :5443 - TLS 1.3 / mTLS"| TLS["Gateway TLS"]
    PLAIN <--> A["Simulator industrial A"]
    TLS <--> B["Simulator industrial B"]
    PKI["PKI: CA, certificate, CRL, roluri"] --> TLS
    PLAIN --> AUDIT["Audit JSONL"]
    TLS --> AUDIT
```

| Adresă | Componentă | Transport |
| --- | --- | --- |
| `127.0.0.1:8765` | Interfață de administrare | HTTP local |
| `127.0.0.1:5000` | Gateway nesecurizat | TCP în clar |
| `127.0.0.1:5443` | Gateway securizat | TCP + TLS 1.3/mTLS |

Browserul comunică cu backend-ul prin HTTP. Backend-ul deschide socket-uri reale către gateway-uri; interfața nu modifică direct variabilele simulatorului. Fiecare gateway controlează un proces independent.

> Interfața HTTP locală nu este canalul industrial criptat. Pentru comparația de securitate se analizează porturile 5000 și 5443, nu 8765.

## Instalare și pornire

### Cerințe

- Python 3.11 sau ulterior, cu OpenSSL care suportă TLS 1.3.
- `cryptography>=43,<47` (declarată în `requirements.txt`).
- Browser web.
- Opțional: Wireshark cu Npcap pe Windows, pentru capturarea traficului loopback.

### Windows – pornire rapidă

Din rădăcina proiectului, deschide prin dublu-click **`Porneste_UI.bat`**. Scriptul creează mediul virtual dacă lipsește, instalează dependența dacă este necesar și pornește aplicația.

Accesează [http://127.0.0.1:8765](http://127.0.0.1:8765) dacă browserul nu se deschide automat. Apasă **Pornește gateway-urile**.

### Windows – instalare manuală (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -c "import ssl; print(ssl.OPENSSL_VERSION, ssl.HAS_TLSv1_3)"
.\.venv\Scripts\python.exe -m isra.web
```

Nu este necesară activarea mediului virtual sau modificarea politicii PowerShell dacă se utilizează direct executabilul Python.

### Ubuntu / Linux

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip
bash porneste_ui.sh
```

Alternativ:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m isra.web
```

### Certificate la prima pornire

`LabSession` generează automat infrastructura PKI modernă în `certs-v2/` la pornirea gateway-urilor, dacă directorul nu există. Pentru inițializare manuală, înainte de pornire, se poate rula `python -m isra.pki_admin init` (cu mediul virtual activ).

Inițializarea refuză suprascrierea unui director existent. Nu distribui certificatele împreună cu cheile private: fiecare instalare de laborator trebuie să își genereze propria PKI.

## Utilizarea aplicației

### Panou de control

1. Apasă **Pornește gateway-urile**.
2. Selectează **TCP în clar** sau **TLS securizat**.
3. Folosește **Pornește pompa**, **Oprește pompa** și **Citește starea**.
4. Activează **Actualizare live** pentru a urmări evoluția temperaturii și presiunii.
5. Deschide **Ultimul răspuns tehnic** pentru răspunsurile JSON și detaliile operației.

În **Opțiuni avansate** se poate selecta identitatea TLS, inspecta certificatul și sesiunea TLS sau transmite manual un mesaj JSON. **Verifică accesul fără certificat** testează controlul neautorizat pe canalul selectat.

### Analiza comparativă TCP versus TLS

Apasă **Rulează analiza**. Scenariul verifică rezultatele fiecărei operații și pune actualizarea live în pauză.

| Etapă | TCP :5000 | TLS :5443 |
| --- | --- | --- |
| Pornire legitimă | Acceptată | Acceptată |
| Resetare și citire inițială | Pompă oprită | Pompă oprită |
| Tentativă fără certificat client | Acceptată | Autentificare respinsă |
| Citire finală legitimă | **Pompă pornită** | **Pompă oprită** |

În **Corelare fluxuri Wireshark** sunt afișate porturile sursă, destinațiile și momentele conexiunilor. Aceste informații permit identificarea fiecărei operații în captura de rețea.

### Fila Securitate

| Funcție | Comportament așteptat |
| --- | --- |
| **Verificare RBAC** | Viewer citește starea, dar nu poate modifica pompa. |
| **Verificare revocare** | Certificatul `demo-viewer` este acceptat înainte de revocare și respins ulterior. |
| **Validare completă** | Verifică Operator, Viewer, lipsa certificatului, revocarea și accesul Operatorului după revocare. |
| **Administrare certificate** | Reînnoirea identității selectate și actualizarea CRL. |
| **Evenimente de securitate** | Autentificări, autorizări, execuții și motive de respingere. |
| **Diagnostic sistem** | Rulează suita de teste automate. |

Validarea completă lasă pompa TLS pornită dacă toate verificările reușesc. Demonstrația revocării folosește clientul dedicat `demo-viewer`, nu certificatele Operatorului sau Viewer-ului obișnuit.

### Oprire

Apasă **Oprește gateway-urile**, apoi `Ctrl+C` în terminalul serverului web. Închiderea tabului din browser nu oprește aplicația.

## Demonstrație cu Wireshark

### 1. Pregătirea capturii

1. Pornește aplicația și gateway-urile.
2. Debifează **Actualizare live** pentru a evita conexiunile periodice suplimentare.
3. În Wireshark selectează **Adapter for loopback traffic capture** pe Windows sau `lo` pe Linux.
4. Introdu următorul **Capture Filter**:

```text
tcp port 5000 or tcp port 5443
```

5. Pornește captura, apoi apasă **Rulează analiza** în ISRA.
6. După finalizare, oprește captura și salvează fișierul `.pcapng`.

### 2. TCP în clar

Aplică filtrul de afișare:

```text
tcp.port == 5000
```

Selectează un pachet și folosește **Follow → TCP Stream**. În ASCII/UTF-8 sunt vizibile comenzile `set_pump`, `get_status` și răspunsurile JSON. Antetul binar de patru octeți poate apărea ca puncte.

### 3. TLS 1.3

```text
tcp.port == 5443
```

Deschide un flux legitim prin **Follow → TCP Stream**. Conținutul JSON nu este lizibil fără secretele sesiunii TLS. Dacă protocolul nu este recunoscut automat, utilizează **Analyze → Decode As… → TLS**.

Pentru confirmarea versiunii negociate:

```text
tcp.port == 5443 && tls.handshake.type == 2 && tls.handshake.extensions.supported_version == 0x0304
```

În `Server Hello → Extension: supported_versions`, valoarea `0x0304` confirmă TLS 1.3. Valoarea istorică `0x0303` (TLS 1.2) din antet este păstrată pentru compatibilitate și nu indică versiunea negociată.

### 4. Identificarea accesului neautorizat

În rezultatul analizei, notează porturile sursă ale operațiilor **Acces fără certificat**. Pentru a izola un flux în Wireshark, înlocuiește `PORT_SURSA` cu valoarea din aceeași captură:

```text
tcp.port == PORT_SURSA && tcp.port == 5000
```

Pentru tentativa TLS, înlocuiește portul 5000 cu 5443 și folosește portul sursă al conexiunii TLS.

Pe TCP, comanda este vizibilă și acceptată. Pe TLS, corelează fluxul cu evenimentul `authentication_failed` și motivul `PEER_DID_NOT_RETURN_A_CERTIFICATE` din audit. Confirmă că pompa TLS rămâne oprită după tentativă.

> În TLS 1.3, eticheta `Application Data` poate reprezenta inclusiv mesaje criptate de handshake. O conexiune TCP reușită sau un `FIN/RST` nu demonstrează singur succesul ori motivul respingerii autentificării.

### 5. Dovezi existente

- [Captură Wireshark inclusă](docs/evidence/wireshark-02/ssi-local.pcapng)
- [Observații asupra capturii](docs/evidence/wireshark-02/OBSERVATIONS.md)
- [Ghidul complet Wireshark](docs/WIRESHARK.md)

Numerele de flux și porturile sursă din captura documentată nu trebuie reutilizate pentru capturi noi.

## Mecanisme de securitate

| Mecanism | Implementare |
| --- | --- |
| TLS 1.3 | Versiunea minimă și maximă sunt impuse prin `ssl.SSLContext`. |
| mTLS | Clientul și gateway-ul își verifică reciproc certificatele X.509. |
| PKI | CA locală și certificate generate prin `cryptography`; chei EC P-256 implicit. |
| RBAC | Amprenta SHA-256 a certificatului verificat este asociată unui rol în `roles.json`. |
| CRL | OpenSSL verifică revocarea certificatului client la conexiunile noi. |
| Fail closed | Politica de încredere invalidă sau CRL expirată blochează accesul TLS. |
| Limitarea resurselor | Lungime maximă, timeout-uri, limitarea adâncimii JSON și a workerilor. |
| Audit | Evenimente de autentificare, autorizare și execuție, în format JSONL. |

### Permisiuni

| Identitate | Citirea stării | Controlul pompei |
| --- | :---: | :---: |
| Operator | Da | Da |
| Viewer | Da | Nu |
| Demo-viewer (valid) | Da | Nu |
| Certificat revocat sau absent | Nu | Nu |
| Certificat valid fără rol înregistrat | Nu | Nu |

Autentificarea stabilește identitatea clientului. Autorizarea stabilește ce comenzi poate executa. Rolul este determinat la gateway, nu declarat de client în JSON.

### Administrarea PKI

Cu mediul virtual activ, din rădăcina proiectului:

```bash
python -m isra.pki_admin renew server
python -m isra.pki_admin renew operator
python -m isra.pki_admin renew viewer
python -m isra.pki_admin renew demo-viewer
python -m isra.pki_admin refresh-crl
```

Pe Windows se poate înlocui `python` cu `.\.venv\Scripts\python.exe`. Oprește gateway-urile pentru această procedură manuală de întreținere. Reînnoirea emite o nouă identitate criptografică și nu revocă automat toate certificatele vechi. Actualizarea CRL păstrează revocările existente.

Verifică valabilitatea certificatelor și a CRL înaintea demonstrației. CRL trebuie republicată înainte de expirare (intervalul configurat este de 30 de zile). Vezi [SECURITY.md](docs/SECURITY.md) pentru administrarea completă.

## Implementarea tehnică

### Protocol de aplicație

Fiecare conexiune transportă o cerere și un răspuns. TCP nu delimitează mesajele, astfel că ISRA utilizează un protocol *length-prefixed JSON*:

```text
[4 octeți: lungime unsigned big-endian][N octeți: obiect JSON UTF-8]
```

Comenzile acceptate sunt:

```json
{"command":"get_status"}
```

```json
{"command":"set_pump","value":true}
```

```json
{"command":"set_pump","value":false}
```

Exemplu orientativ de răspuns:

```json
{"ok":true,"state":{"pump":false,"temperature_c":22.0,"pressure_bar":1.0,"simulation_seconds":0.0}}
```

`protocol.py` reconstituie mesajele fragmentate și validează dimensiunea, codificarea și schema. Sunt respinse cheile duplicate, câmpurile suplimentare, tipurile invalide, valorile numerice nefinite și JSON-ul incorect.

| Parametru | Valoare |
| --- | --- |
| Dimensiune payload | 1–4096 octeți |
| Adâncime maximă JSON | 8 |
| Termen recepție mesaj | 5 secunde |
| Timeout handshake | 5 secunde |
| Workeri gateway activi | Maximum 16 |

În **Opțiuni avansate → Trimite mesajul**, exemplul `{"command":"set_pump","value":"true"}` trebuie respins deoarece valoarea este text, nu boolean. **Testează limita** verifică respingerea unui antet care declară 4097 octeți, înainte de citirea corpului.

### Simulator industrial

`ProcessSimulator` actualizează temperatura și presiunea folosind un model exponențial de ordinul întâi:

```text
x_nou = x + (x_tinta - x) * (1 - exp(-dt / tau))
```

| Stare pompă | Temperatură țintă | Presiune țintă |
| --- | ---: | ---: |
| Oprită | 22 °C | 1 bar |
| Pornită | 45 °C | 4 bar |

Constantele de timp sunt 20 s pentru temperatură și 5 s pentru presiune. Un thread actualizează procesul aproximativ la 100 ms; un `threading.Lock` sincronizează accesul la stare.

### Traseul unei comenzi

```text
JavaScript → POST /api/action → WebLab → LabSession.exchange()
→ socket TCP → handshake TLS (dacă este selectat)
→ gateway → validare JSON → RBAC (TLS modern)
→ ProcessSimulator.execute() → răspuns → interfață
```

Frontend-ul este implementat în HTML, CSS și JavaScript, fără framework-uri web. Backend-ul utilizează `http.server`, un worker pentru operațiile laboratorului și polling pentru actualizarea interfeței. API-ul local verifică Host, Origin și tokenul de sesiune. Certificatele private nu sunt servite browserului.

### Audit

Interfața web scrie evenimentele în `audit/web.jsonl`. Gateway-urile CLI utilizează propriile jurnale. Evenimentele includ data UTC, portul sursă, identitatea verificată, rolul, comanda și rezultatul. Auditul permite corelarea fluxurilor Wireshark cu deciziile gateway-ului.

## Demonstrații din terminal

> Oprește interfața și gateway-urile existente înainte de a porni demonstrațiile CLI: utilizează aceleași porturi.

Cu mediul virtual activ:

```bash
python -m isra.demo
python -m isra.demo --capture --evidence run-wireshark.json
```

Demonstrațiile automate folosesc certificate temporare, verifică rezultatele și eliberează porturile la final. Pentru opțiunea `--evidence`, alege un nume nou de fișier. Pornește Wireshark înainte de comanda cu `--capture`.

Pentru experimentul manual, inițializează PKI dacă nu există, apoi pornește gateway-urile în două terminale separate:

```bash
# Terminal 1
python -m isra.server --mode plain
```

```bash
# Terminal 2
python -m isra.server --mode tls
```

În al treilea terminal, cu mediul virtual activ, poți verifica accesul legitim și permisiunile în laboratorul local:

```bash
python -m isra.client --mode plain status
python -m isra.client --mode tls pump-on
python -m isra.client --mode tls --identity viewer status
python -m isra.client --mode tls --identity viewer pump-off
python -m isra.client --mode tls pump-off
```

Clientul dedicat pentru demonstrația accesului fără certificat este `isra.unauthorized_client`. Scenariul automat și butonul **Rulează analiza** includ deja verificarea comparativă a acestuia.

## Teste automate

```bash
python -m unittest discover -v
```

Sau, pe Windows:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

Testele verifică protocolul, simularea, comunicația TCP, configurarea TLS, certificatele, RBAC, revocarea, limitarea resurselor și API-ul web. Testele de integrare utilizează porturi efemere și PKI temporară. Testele Tkinter pot fi omise dacă nu este disponibil un mediu grafic.

Rezultatul real al suitei trebuie verificat în terminal sau prin **Diagnostic sistem**. Testele nu necesită certificate de producție sau echipamente fizice.

## Structura proiectului

```text
SSI/
├── isra/
│   ├── web.py                  # API HTTP și interfață web
│   ├── web_assets/             # HTML, CSS și JavaScript
│   ├── lab.py                  # Coordonatorul laboratorului
│   ├── server.py               # Gateway TCP/TLS
│   ├── client.py               # Client legitim CLI
│   ├── protocol.py             # Framing și validare JSON
│   ├── process.py              # Simulator industrial
│   ├── security.py             # TLS, mTLS și politica de acces
│   ├── pki_admin.py            # Administrarea PKI
│   ├── pki_layout.py           # Layout și verificări certificate
│   ├── certificates.py         # Primitive PKI și suport legacy
│   ├── audit.py                # Jurnalizare JSONL
│   ├── unauthorized_client.py  # Client demonstrativ fără certificat
│   ├── capture_scenario.py      # Scenariu comparativ Wireshark
│   ├── demo.py                 # Demonstrații CLI
│   └── gui.py                  # Interfață Tkinter alternativă
├── tests/                      # Teste automate
├── docs/                       # Documentație și dovezi
├── .vscode/                    # Configurații VS Code
├── .gitignore
├── Porneste_UI.bat             # Lansator Windows
├── porneste_ui.sh              # Lansator Linux
├── pyproject.toml
├── requirements.txt
└── README.md
```

Directoarele `.venv/`, `certs-v2/`, `certs/`, `audit/` și cache-urile sunt fișiere generate local, nu componente care trebuie versionate. Păstrează în Git codul, testele și documentația; publică doar capturi de laborator verificate, fără secrete. Dacă chei private au fost deja publicate, eliminarea din index nu le șterge din istoricul Git: tratează-le ca fiind compromise și regenerează PKI.

## Depanare

| Problemă | Verificare |
| --- | --- |
| Browserul nu se deschide | Accesează manual `http://127.0.0.1:8765`. |
| Port deja utilizat | Oprește celelalte instanțe UI/CLI. Pentru HTTP se poate folosi `python -m isra.web --port 8766`. |
| TLS nu funcționează | Verifică suportul OpenSSL, certificatele, cheia activă și valabilitatea CRL. |
| PKI incompletă | Inspectează și mută separat directorul incomplet înainte de o nouă inițializare. Nu suprascrie PKI existentă. |
| Wireshark nu capturează | Selectează loopback, verifică Npcap și pornește captura înaintea analizei. |
| Wireshark indică TLS 1.2 în antet | Verifică `supported_versions` din ServerHello. |
| Viewer nu poate controla pompa | Este comportamentul intenționat al RBAC. |

## Limitări și documentație

Proiectul este un laborator local și nu este destinat utilizării în producție. Nu implementează PLC-uri reale, Modbus, OPC UA, VPN, SSH sau acces între calculatoare. Canalul TCP este intenționat neautentificat și trebuie păstrat pe loopback. Cheile sunt stocate în fișiere locale, iar CA și gateway-ul nu sunt izolate la nivelul sistemului de operare. Auditul nu este protejat împotriva modificării ulterioare.

Demonstrația atacului reprezintă trimiterea unei comenzi valide printr-o conexiune nouă de către un client neautorizat, nu modificarea pachetelor în tranzit. Revocarea se aplică la conexiunile noi; nu reprezintă terminarea instantanee a sesiunilor existente. Testele de limite nu certifică rezistența la DDoS. Proiectul ilustrează mecanisme de securitate industrială, fără a revendica o certificare ISA/IEC 62443 sau conformitate formală NIST.

### Documentație suplimentară

- [Implementare și verificări](docs/IMPLEMENTATION.md)
- [Arhitectură de securitate și administrare PKI](docs/SECURITY.md)
- [Ghid Wireshark](docs/WIRESHARK.md)
- [Model de raport](docs/REPORT.md)

### Referințe tehnice

- [Python – socket](https://docs.python.org/3/library/socket.html)
- [Python – ssl](https://docs.python.org/3/library/ssl.html)
- [RFC 8446 – TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [Cryptography – X.509](https://cryptography.io/en/latest/x509/tutorial/)
- [Wireshark – Follow Stream](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)
- [NIST SP 800-82 Rev. 3 – Guide to Operational Technology Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
