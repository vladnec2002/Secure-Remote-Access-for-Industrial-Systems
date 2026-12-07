# SSI – Industrial Secure Remote Access

**Student:** [completează] · **Grupă:** [completează] · **Data demonstrației:** [completează]

## Obiectiv și arhitectură

Centrul de control schimbă mesaje cu un gateway prin socket-uri TCP. Gateway-ul
validează mesajele și comandă un proces simulat, format dintr-o pompă și două
mărimi observabile: temperatura și presiunea. Două instanțe separate permit
comparația în aceeași rulare: TCP în clar pe `127.0.0.1:5000` și TLS 1.3 cu
autentificare mutuală pe `127.0.0.1:5443`. Consola web este interfața centrului de control.

Un socket este capătul software al unei conexiuni. Gateway-ul deschide un
listener și acceptă conexiuni; pentru fiecare conexiune citește o cerere, trimite
un răspuns și închide socket-ul. TCP livrează un flux de octeți, fără granițele
mesajelor JSON. Protocolul folosește un antet de 4 octeți pentru lungime, urmat de
un obiect JSON UTF-8. Limita este 4096 octeți de corp. Logica simulatorului este
aceeași pe ambele canale; se schimbă transportul și politica de acces.

## Securizarea comunicației

TLS 1.3 negociază chei de sesiune și protejează integritatea și confidențialitatea
mesajelor. Certificatul X.509 leagă o identitate de o cheie publică. Clientul
verifică lanțul și numele serverului; serverul cere, la rândul său, certificat
de client și îl validează, inclusiv expirarea și CRL. mTLS stabilește identitatea;
RBAC decide ce comenzi îi sunt permise. Operatorul poate citi și controla,
Viewer-ul doar citește. Registrul de roluri folosește amprenta certificatului,
iar aplicația nu revine automat de la TLS la TCP în caz de eșec.

## Ipoteză și metodă

Se disting un **observator pasiv**, care poate vedea pachetele, și un **client
fără certificat**, care încearcă să trimită o comandă validă numai către
simulator. Observatorul nu are secretele de sesiune. Pe fiecare canal se trimite
mai întâi aceeași comandă legitimă de pornire. Apoi pompa se oprește și se
verifică starea inițială. Se încearcă pornirea fără certificat, iar operatorul
citește din nou starea. Nu se modifică pachete în tranzit.

În Wireshark, pe loopback, se filtrează strict `127.0.0.1` și porturile
5000/5443. Fiecare pas este asociat fluxului prin portul sursă din aplicație și
din captură. Urmează [pașii de reproducere](WIRESHARK.md).

## Rezultate așteptate

| Probă | TCP în clar | TLS 1.3 cu mTLS |
|---|---|---|
| Comanda legitimă de pornire | Acceptată | Acceptată |
| Stare după resetare, înainte de tentativă | Oprită | Oprită |
| Aceeași comandă fără certificat | Acceptată | Handshake respins |
| Stare după tentativă | Pornită | Oprită |
| Vizibilitate în Wireshark | Cerere și răspuns JSON lizibile | Antete, dimensiuni, momente și negociere vizibile; corpul JSON nu este lizibil fără secrete |

În rularea inclusă, [captura reală](evidence/wireshark-02/ssi-local.pcapng)
conține 139 de pachete și zece fluxuri. [Rezultatul JSON](evidence/wireshark-02/run.json)
și [analiza TShark](evidence/wireshark-02/OBSERVATIONS.md) documentează asocierea
fluxurilor și motivul respingerii. Dacă refaci experimentul, înlocuiește porturile,
numerele de flux și figurile cu valorile obținute în captura ta.

## Figuri de completat cu capturi reale

### Figura 1 — TCP în clar

> **Inserează imaginea 1 aici:** Follow → TCP Stream, cererea `set_pump` și
> răspunsul `"pump":true` pentru clientul fără certificat. Captura inclusă: fluxul 3.

### Figura 2 — TLS 1.3 și suita negociată

> **Inserează imaginea 2 aici:** ServerHello al operatorului, cu
> Supported Versions = TLS 1.3 și Cipher Suite. Captura inclusă: cadrul 58, fluxul 5.

### Figura 3 — Date criptate pe TLS

> **Inserează imaginea 3 aici:** Follow → TCP Stream pe conexiunea legitimă TLS.
> Înregistrările sunt binare; comanda JSON nu este vizibilă.
> Captura inclusă: fluxul 5.

### Figura 4 — Refuz și stare finală

> **Inserează imaginea 4 aici:** fluxul TLS al clientului fără certificat, alături
> de jurnalul gateway-ului și citirile pompei înainte/după. Captura inclusă: fluxul
> 8, port sursă 60375, audit #17. Un ServerHello sau o închidere TCP nu stabilește
> singură motivul refuzului.

## Limitări și extindere

Captura demonstrează ce se observă în această rulare; nu dovedește siguranța
cheilor sau absența tuturor atacurilor. TLS nu ascunde dimensiunile și momentele
pachetelor, nu protejează un client compromis și nu acordă permisiuni aplicației.
Modul TCP există doar ca martor experimental. PKI și auditul sunt locale, fără
colectare centralizată sau protecție a cheilor prin HSM. Simulatorul nu
interacționează cu echipamente industriale.

O extindere pe două VM-uri ar configura gateway-ul pe un IP privat explicit,
clientul către acel IP sau DNS privat, certificatul serverului cu SAN
corespunzător și firewall-ul limitat la sursa autorizată și portul 5443. O
variantă VPN + mTLS poate separa zonele, menținând RBAC și CRL la gateway.
Portul TCP în clar rămâne local. [Proiectarea accesului pe două VM-uri](SECURITY.md#extindere-vpn-pe-două-vm-uri-proiectare-fără-implementare)
detaliază distribuirea certificatelor și filtrarea. VPN și SSH nu sunt implementate.
