# Implementare și verificare

Proiectul folosește exclusiv o interfață web locală. Nu necesită componente grafice
native sau pachete Python suplimentare pentru HTTP.

## Componente

- `web.py` și `web_assets/`: consola web, API local și execuție asincronă.
- `lab.py`: ciclul de viață al gateway-urilor și operațiile utilizate de UI.
- `server.py`, `client.py`, `protocol.py`: socket-uri reale și mesaje JSON delimitate.
- `process.py`: simulatorul pompei, temperaturii și presiunii.
- `security.py`, `pki_layout.py`, `pki_admin.py`, `certificates.py`: TLS 1.3, RBAC,
  CRL, certificate și administrare CA. Generatorul PKI istoric rămâne folosit
  de testele de compatibilitate și de emiterea certificatelor.
- `audit.py`: evenimente de securitate JSONL.
- `capture_scenario.py`, `demo.py`, `unauthorized_client.py`: analiza TCP/TLS și
  reproducerea experimentelor fără browser.

## Verificare

```bash
python -m unittest discover -v
node --check isra/web_assets/app.js
```

Suita curentă conține **42 de teste** pentru protocol, simulator, TCP, TLS,
RBAC, CRL, audit, ciclul de viață și API-ul web. Testele folosesc porturi efemere
pe loopback și certificate temporare. Nu este necesar un desktop sau un server
pornit în prealabil. Eșecurile TLS nu declanșează revenirea automată la TCP.

Verificarea JavaScript prin Node este opțională pentru dezvoltare; Node nu este
o dependență de rulare. În mediul de lucru, controlul automat al browserului Firefox
nu a fost disponibil. Aspectul și interacțiunile din browser necesită verificare
manuală; testele HTTP/TCP/TLS verifică funcțiile serverului.

## Captură și documentație

Captura Npcap reală inclusă conține 139 de pachete și zece fluxuri, analizate cu
TShark. Vezi [ghidul Wireshark](WIRESHARK.md), [analiza fluxurilor](evidence/wireshark-02/OBSERVATIONS.md),
[modelul de raport](REPORT.md) și [arhitectura de securitate](SECURITY.md).

## Curățarea proiectului

Au fost eliminate interfața desktop, lansatoarele și testele aferente, lansatoarele
web duplicate și configurația de depanare a ferestrei native. Au fost păstrate
utilitarele CLI, testele de securitate, certificatele, jurnalele, mediul virtual
și capturile existente. Lansatoare unice: `Porneste_UI.bat` pe Windows și
`bash porneste_ui.sh` pe Ubuntu.
