# Industrial Secure Remote Access

Proiect universitar Python: un centru de control TCP comandă o pompă simulată
printr-un gateway industrial. Temperatura și presiunea evoluează în timp.
Experimentul compară TCP în clar cu TLS 1.3 cu autentificare mutuală (mTLS).

**Aplicația operează exclusiv pe `127.0.0.1`. Nu conține integrare cu PLC,
protocoale industriale sau echipamente reale.** Porturile sunt 5000 și 5443.

## Aplicație web — interfața principală

Pe Windows, deschide **Porneste_UI.bat** prin dublu-click.
Browserul deschide automat [http://127.0.0.1:8765](http://127.0.0.1:8765).
Păstrează deschisă fereastra de pornire; **Ctrl+C** închide serverul și gateway-urile.
Închiderea tabului nu oprește procesele.

1. **Pornește gateway-urile** inițializează cele două conexiuni.
2. În **Panou de control**, alege TCP sau TLS și folosește butoanele pompei.
3. **Citește starea** actualizează ambele panouri și confirmă ora citirii.
4. **Rulează analiza** verifică automat cele două canale, pune actualizarea live
   în pauză și afișează stările finale și porturile fluxurilor.
5. **Opțiuni avansate** conține identitatea Operator/Viewer, certificatul și
   mesajele JSON. **Securitate** conține RBAC, CRL, auditul și diagnosticul.
   **Validare completă** execută verificările integrate de acces.

Pe Ubuntu: `bash porneste_ui.sh`. Alternativ, cu mediul virtual activ:
`python -m isra.web`. Pentru alt port HTTP local: `python -m isra.web --port 8766`.
Porturile gateway-urilor rămân **5000/5443**. Nu porni simultan gateway-urile
din interfața web și din terminal: folosesc aceleași porturi.

UI este realizat în HTML/CSS/JavaScript, fără dependențe web suplimentare, și
comunică cu un server Python local. Acesta refolosește `LabSession` pentru
conexiunile TCP/mTLS reale și serializează comenzile pe un worker; serverul HTTP
răspunde în continuare la citirile stării în timpul operațiilor. Certificatele
nu sunt trimise browserului, iar fișierele private nu sunt servite prin HTTP.
API-ul verifică adresa Host, originea și un token de sesiune pentru a refuza
comenzile trimise de alte pagini web.

Pagina HTTP locală este panoul de administrare al laboratorului, **nu** canalul
industrial securizat. În Wireshark folosește în continuare doar filtrul pentru
5000/5443. Nu există publicare, bind public sau acces de pe alte calculatoare.

## Instalare pe Ubuntu din terminal

Este necesar Python 3.11 sau ulterior, cu suport OpenSSL pentru TLS 1.3.
Pe Ubuntu 24.04, Python 3.12 oferă o configurație potrivită.
Din directorul proiectului:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -c 'import ssl; print(ssl.OPENSSL_VERSION, ssl.HAS_TLSv1_3)'
python -m unittest discover -v
python -m isra.pki_admin init
```

Comenzile se execută din rădăcina proiectului; instalarea pachetului nu este
necesară. `cryptography` este folosit la administrarea PKI și verificări X.509;
comunicația folosește biblioteca standard Python. Nu sunt necesare drepturi
root pentru server sau client. Generarea nu suprascrie niciodată un director existent.

## Demonstrație într-o singură comandă

Pentru captură pornește Wireshark înainte de generarea traficului:

```bash
python -m isra.demo --capture --evidence run-wireshark.json
```

Nu porni comenzile CLI dacă gateway-urile din interfața web sunt deja active. Găsești
pașii pentru Windows, filtrele și exemplele în [ghidul de captură](docs/WIRESHARK.md)
și locurile pentru imagini în [modelul pentru raport](docs/REPORT.md).

Demonstrația CLI originală rămâne disponibilă:

```bash
python -m isra.demo
```

Comanda pornește ambele gateway-uri pe 5000/5443, generează certificate temporare
și execută clienții ca procese separate. Verifică automat că:

1. Un client fără credențiale pornește pompa pe TCP în clar.
2. Același client este respins pe TLS, iar pompa rămâne oprită.
3. Clientul cu certificat valid poate porni pompa pe TLS.

La final afișează `PASS`, oprește serverele și șterge propriile certificate
temporare. Închide serverele manuale înainte de demonstrație, pentru a elibera
porturile. Demonstrația CLI nu modifică directoarele de certificate existente.

## Experiment manual

Activează mediul virtual în fiecare terminal. Serverele de mai jos au instanțe
separate ale simulatorului, fiecare inițial cu pompa oprită.

Terminalul 1 — gateway în clar:

```bash
python -m isra.server --mode plain
```

Terminalul 2 — gateway securizat:

```bash
python -m isra.server --mode tls
```

Terminalul 3 — centrul de control și clientul neautorizat:

```bash
python -m isra.client --mode plain pump-off
python -m isra.unauthorized_client --mode plain pump-on
python -m isra.client --mode plain status

python -m isra.client --mode tls pump-off
python -m isra.client --mode tls --identity viewer status
python -m isra.client --mode tls --identity viewer pump-on   # refuz RBAC
python -m isra.unauthorized_client --mode tls pump-on
python -m isra.client --mode tls status
python -m isra.client --mode tls pump-on
sleep 3
python -m isra.client --mode tls status
python -m isra.client --mode tls pump-off
```

Comanda neautorizată folosește un mesaj JSON valid; vulnerabilitatea demonstrată
este **lipsa autentificării expeditorului**, nu execuția de cod sau ocolirea
validării JSON. Clientul de demonstrație nu încarcă cheia sau certificatul
clientului legitim. În modul TLS încarcă numai certificatul public al CA pentru
a verifica serverul.

În clar, rezultatul este `outcome: accepted` și `pump: true`. Pe TLS apare
`tls_rejected` sau `connection_rejected`, iar starea rămâne `pump: false`.
Verifică jurnalul gateway-ului pentru `TLS handshake rejected:
PEER_DID_NOT_RETURN_A_CERTIFICATE`: un simplu reset TCP nu dovedește cauza
respingerii. `inconclusive` indică o problemă de transport, de exemplu server oprit.
CLI returnează cod 0 pentru rezultatul așteptat al demonstrației, inclusiv
respingerea TLS; alte rezultate returnează 1. Clientul legitim returnează 0 numai
pentru un răspuns cu `ok: true`.

Oprirea serverelor: `Ctrl+C`. Starea se păstrează între conexiuni în memoria
gateway-ului și se resetează la repornire.

## Protocol și validare

Fiecare conexiune transportă o cerere și un răspuns:

```text
4 octeți: lungime fără semn, big-endian | N octeți: obiect JSON UTF-8
```

Lungimea permisă este 1–4096 octeți, fără antet. TCP este un flux: citirea repetată
reconstituie atât antetul, cât și corpul, chiar când sunt fragmentate în pachete.
Termenul pentru citirea unui mesaj întreg este 5 secunde; handshake-ul are separat
timeout de 5 secunde. Sunt cel mult 16 fire pentru conexiuni active și o coadă de
ascultare solicitată de 16 conexiuni (implementarea cozii depinde de sistem).

Comenzi acceptate, fără câmpuri suplimentare:

```json
{"command":"get_status"}
{"command":"set_pump","value":true}
{"command":"set_pump","value":false}
```

`value` trebuie să fie boolean JSON; `1`, `"true"` sau `null` sunt respinse.
Se resping și cheile duplicate, JSON invalid, UTF-8 invalid, valori numerice
nefinite, structuri imbricate peste adâncimea 8 și cadre trunchiate sau prea mari.
Comenzile invalide nu modifică procesul. Erorile de protocol primesc un răspuns
JSON cu `ok: false`, apoi conexiunea se închide; erorile TLS sunt tratate înainte
de executarea oricărei comenzi.

Exemplu de răspuns:

```json
{"ok":true,"state":{"pump":false,"temperature_c":22.0,"pressure_bar":1.0,"simulation_seconds":0.0}}
```

Starea este protejată de un lock. Un ceas separat actualizează simulatorul la
aproximativ 100 ms. Pompa pornită conduce temperatura spre 45 °C și presiunea spre
4 bar; oprită, spre 22 °C și 1 bar. Apropierea este exponențială, cu constante
de timp de 20 s și 5 s. Valorile sunt didactice, fără semnificație de control real.

## Certificate, roluri și audit

TLS 1.3 cu mTLS verifică identitatea ambelor părți. Gateway-ul mapează amprenta
SHA-256 a certificatului verificat la o identitate și un rol local: **Operator**
citește și controlează pompa, **Viewer** doar citește. CRL semnată este aplicată
la următoarea conexiune TLS; OpenSSL respinge certificatele revocate. Modul TCP
rămâne intenționat neautentificat, pentru comparație.

Fila **Securitate** și fișierele locale `audit/*.jsonl` arată separat
autentificarea, autorizarea și execuția. Vezi [arhitectura de securitate, migrarea,
comenzile de administrare și procedura de validare](docs/SECURITY.md).

## VS Code

1. Deschide rădăcina proiectului în VS Code și instalează extensia Python Microsoft
   și Python Debugger.
2. Rulează **Python: Select Interpreter** și alege `.venv/bin/python` pe Ubuntu
   sau `.venv/Scripts/python.exe` pe Windows.
3. Generează certificatele din terminalul integrat.
4. În **Run and Debug**, selectează `Interfata web`. Celelalte configurații sunt
   disponibile pentru depanarea separată a componentelor TCP/TLS.
5. Deschide **Testing**, descoperă și rulează testele `unittest`.

Configurațiile sunt incluse în `.vscode/`. Nu porni demonstrația completă cât timp
gateway-urile manuale folosesc aceleași porturi.

Pe Windows, instalarea alternativă este:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m isra.pki_admin init
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m isra.demo
```

Nu este necesară schimbarea politicii PowerShell dacă folosești direct executabilul.

## Teste și structură

```bash
python -m unittest discover -v
```

Testele de integrare folosesc porturi efemere pe loopback și PKI temporară;
nu necesită servere deja pornite sau certificate manuale. Eșecurile nu sunt mascate
prin skip dacă TLS sau o dependență lipsește.

```text
isra/
  protocol.py             JSON, framing, validare și limite
  process.py              pompă, temperatură, presiune
  server.py               gateway TCP/TLS și ceasul simulatorului
  client.py               centru de control
  security.py             TLS 1.3, mTLS și încărcarea politicii
  pki_admin.py            emitere, reînnoire și revocare, în proces separat
  pki_layout.py           citirea politicii și a certificatelor
  audit.py                evenimente structurate JSONL
  certificates.py         generatorul PKI vechi și primitive de emitere
  lab.py                  ciclul de viață al gateway-urilor și scenarii interactive
  unauthorized_client.py  demonstrarea comenzii neautorizate
  demo.py                 scenariu complet cu verificări
  capture_scenario.py     aceleași comenzi, marcaje de flux și rezultate pentru Wireshark
  web.py                 server HTTP local și execuția asincronă a comenzilor
  web_assets/            interfață web simplificată, fără biblioteci externe
tests/                    teste unitare și de integrare
docs/WIRESHARK.md          captură și observații pentru raport
docs/IMPLEMENTATION.md     etape și rezultate de verificare
docs/SECURITY.md           RBAC, PKI, audit, migrare și proiectarea accesului VPN
docs/REPORT.md             model de raport cu locuri pentru capturi reale
.vscode/                  depanare și descoperirea testelor
```

Instrucțiunile de captură sunt în [docs/WIRESHARK.md](docs/WIRESHARK.md), iar
etapele sunt în [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md).

Referințe: [Python ssl](https://docs.python.org/3/library/ssl.html),
[cryptography X.509](https://cryptography.io/en/latest/x509/tutorial/),
[Wireshark Follow Stream](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)
și [Wireshark TLS](https://wiki.wireshark.org/TLS).
