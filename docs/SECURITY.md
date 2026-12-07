# Arhitectură și administrare de securitate

Laboratorul rulează exclusiv pe `127.0.0.1`. Pe portul 5000, clientul și gateway-ul
folosesc TCP în clar și simulatorul aferent. Pe 5443, un simulator separat primește
comenzi numai după verificările TLS și RBAC. Gateway-ul nu comandă echipamente reale.
Interfața web și CLI folosesc același protocol. Serverul web execută operațiile de
rețea, PKI și testare pe un worker; operațiile de semnare rulează într-un proces CA separat.

```mermaid
flowchart LR
    C[Centru de control] -->|TCP 5000: comparație locală| P[Gateway TCP și simulator]
    C -->|mTLS 1.3 pe 5443| A[Gateway TLS: lanț, EKU, expirare și CRL]
    A --> R[RBAC: amprentă certificat și registru local]
    R -->|Comandă autorizată| S[Simulator TLS]
    A --> J[Audit JSONL]
    R --> J
    S --> J
    CA[Proces CA separat] -->|CRL semnată și registru publicat| A
```

## Autentificare și autorizare

Python `ssl` și OpenSSL negociază exclusiv TLS 1.3. Clientul verifică lanțul până la
CA de laborator și numele serverului (`localhost`, cu SAN DNS și IP loopback).
Gateway-ul impune `CERT_REQUIRED` și verifică lanțul clientului, scopul certificatului,
perioada de valabilitate și lista de revocări. Cheile private rămân la titulari.
Gateway-ul v2 dezactivează tichetele de sesiune: fiecare conexiune din laborator
trece prin verificarea certificatului. Nu există trecere automată la TCP.

Autentificarea stabilește dacă certificatul este acceptat. După handshake,
gateway-ul calculează SHA-256 peste certificatul DER verificat și consultă
`gateway/roles.json`. Certificatul trebuie să figureze exact în registrul de roluri;
un certificat semnat de CA cu același nume, dar cu altă amprentă neînregistrată,
nu primește permisiuni. Câmpuri JSON precum `role` sunt invalide.

| Rol în registru | `get_status` | `set_pump` |
|---|---|---|
| Operator | Permis | Permis |
| Viewer | Permis | Refuzat |
| Certificat neînregistrat | Refuzat | Refuzat |

Refuzul RBAC întoarce JSON cu `authorization_denied` după un handshake reușit.
Pompa își păstrează starea. În schimb, un certificat respins de OpenSSL nu
obține o sesiune acceptată de gateway și nu primește răspuns JSON de la server.
Pe unele platforme clientul vede EOF; interfața îl corelează cu evenimentul
gateway-ului prin portul sursă al conexiunii, pentru a afișa motivul verificat.

## PKI v2, migrare și rotație

PKI v2 folosește implicit ECDSA P-256 cu SHA-256: semnăturile și cheile publice sunt
mai compacte decât cu RSA 2048, iar stiva OpenSSL din laborator suportă ambele.
`--algorithm rsa` permite emiterea sau rotația cu RSA 2048 dacă o stivă compatibilă
TLS 1.3 nu acceptă ECDSA. Tipul cheii certificatului nu este suita TLS negociată.
Certificatele finale expiră la 30 de zile; CA de laborator are valabilitate 10 ani.

```text
certs-v2/
  ca/                            material privat folosit numai în administrarea CA
    ca.crt, ca.key
  gateway/                       singurul subdirector necesar gateway-ului TLS
    ca.crt, clients.crl, roles.json
    identity/current, identity/<serie>/identity.crt și identity.key
  clients/<identitate>/           copiază numai directorul titularului
    ca.crt, current, <serie>/identity.crt și identity.key
```

Prima pornire din UI creează `certs-v2/` dacă nu există. Alternativ, rulează
`python -m isra.pki_admin init`. Vechiul `certs/` nu este citit automat, modificat
sau șters. Pentru migrare distribuie certificatele individuale noi și noul
certificat public CA, pornește gateway-ul cu noua PKI și verifică întâi o citire
și o comandă autorizată. Dacă alegi un alt director, folosește `--root` la
administrare și `--cert-dir` la client și server. Generatorul vechi rămâne
disponibil; utilizarea PKI vechi pe server cere explicit
`--mode tls --cert-dir certs --legacy-pki`. Acest mod istoric păstrează mTLS,
dar nu are RBAC sau CRL; nu face parte din demonstrația v2.

```bash
python -m isra.pki_admin issue operator-ana --role operator
python -m isra.client --mode tls --identity operator-ana status
python -m isra.pki_admin renew operator-ana
python -m isra.pki_admin revoke operator-ana --serial SERIA_VECHE
python -m isra.pki_admin renew server --algorithm rsa
python -m isra.pki_admin revoke viewer
python -m isra.pki_admin refresh-crl
```

Emite o identitate diferită pentru fiecare persoană, cu cheia proprie. Identitățile
`operator`, `viewer` și `demo-viewer` sunt conturi demonstrative. Reînnoirea emite
o cheie și un certificat cu serie nouă, păstrează rolul și schimbă pointerul
`current`; fișierele vechi rămân intacte. În perioada de tranziție certificatul
vechi rămâne valabil până la expirare sau revocare. Pentru o cheie compromisă,
revocă seria afectată imediat. Pentru rotația CA creează o PKI separată și coordonează
redistribuirea ancorei publice; nu amesteca două CA în layout-ul laboratorului.

`revoke` adaugă seria X.509 în CRL semnată și publică lista prin înlocuire atomică.
Pentru o CA unică, care emite direct certificatele, gateway-ul cere OpenSSL
`VERIFY_CRL_CHECK_LEAF`. Verifică și semnătura, emitentul, intervalul CRL și numărul
în proces. Gateway-ul încarcă automat o nouă politică la următoarea conexiune
fără restart sau regenerarea PKI. O CRL absentă, invalidă sau expirată blochează
conexiunile TLS. Actualizeaz-o în cel mult 30 de zile; `refresh-crl` prelungește
valabilitatea păstrând revocările. Numărul CRL maxim observat este păstrat pe durata
procesului; la restart protecția împotriva restaurării unui fișier vechi depinde
de integritatea distribuției și a stocării. O revocare nu întrerupe o cerere deja
autentificată; fiecare conexiune transportă o singură comandă.

Cheile de laborator nu sunt criptate la export. Pe Linux sunt create cu mod
0600; pe Windows separarea de acces se face prin ACL-uri NTFS. Pe un sistem
separat, păstrează cheia CA offline și copiază către gateway doar `gateway/`,
iar către fiecare operator doar directorul propriu. Nu da procesului gateway
acces în scriere la registrul de roluri sau la lista publicată. Interfața locală
lansează procesul CA din același cont de laborator; aceasta este o separare de
responsabilități, fără izolare OS între rolurile administrative din UI.
În caz de eșec la inițializare, inspectează directorul parțial creat și mută-l
înainte de a relua; inițializarea refuză reutilizarea unui director existent.

## Audit

UI păstrează jurnalul complet în `audit/web.jsonl`. CLI scrie în
`audit/gateway-tls.jsonl` și `audit/gateway-plain.jsonl` (sau `--audit-file`).
O linie JSON include data și ora UTC, sesiunea și secvența, transportul și portul
sursă, identitatea verificată, rolul, comanda recunoscută, decizia de autorizare,
rezultatul execuției și motivul refuzului. Eșecurile handshake-ului includ codul
de verificare OpenSSL dacă este disponibil; nu atribuie o identitate neverificată.
La succes, amprenta certificatului identifică exact versiunea folosită.

Pentru modificarea pompei se scrie mai întâi evenimentul cu execuție `pending`;
dacă acea scriere eșuează, comanda nu pornește. Fișierele nu conțin chei,
certificate complete sau corpuri brute ale cererilor.
Fila **Securitate** afișează evenimentele recente și poate ascunde citirile
reușite; filtrul nu modifică jurnalul. Jurnalele sunt locale, nu au protecție
împotriva modificării și trebuie rotate/arhivate manual. Pentru producție ar fi
necesare colectare separată, retenție, sincronizare de ceas și control de acces.

## Procedură de validare a accesului

Deschide aplicația web, apasă **Pornește gateway-urile** și, opțional, dezactivează
**Actualizare live** pentru o captură mai curată. Deschide **Securitate →
Validare completă**. Procedura trimite comenzi reale, verifică răspunsurile și poate
fi repetat fără a revoca Operatorul sau Viewer-ul obișnuit.

| Pas | Dovadă așteptată |
|---|---|
| 1. Operatorul oprește pompa TLS | Comandă acceptată, `pump: false` |
| 2. Viewer citește pompa | `get_status` acceptat, rol `viewer` |
| 3. Viewer încearcă să pornească pompa | `authorization_denied`, pompa rămâne oprită |
| 4. Clientul se conectează fără certificat | `authentication_failed`, `PEER_DID_NOT_RETURN_A_CERTIFICATE` |
| 5. Se revocă certificatul `demo-viewer`, verificat valid anterior | Noua conexiune eșuează cu `certificate_revoked`, cod 23 |
| 6. Operatorul pornește pompa | Comandă acceptată, `pump: true` |

Pentru încercări individuale, folosește selectorul de identitate din **Opțiuni avansate** și fila
**Securitate**: **Verificare RBAC** sau **Verificare revocare**. Alege **Client de verificare** (`demo-viewer`) după
revocare ca să vezi starea **REVOCAT**. Interfața afișează seria, data expirării,
rolul confirmat de server, versiunea și suita TLS negociate. **Rulează analiza**
rulează experimentul separat TCP în clar versus mTLS și afișează portul sursă pentru fiecare pas.
Vezi [instrucțiunile Wireshark](WIRESHARK.md) pentru corelarea fluxurilor cu auditul.

## Extindere VPN pe două VM-uri: proiectare, fără implementare

Un prototip viitor poate folosi o VM pentru centrul de control și una pentru
gateway/simulator, într-un laborator izolat. Plasează centrul de control și
simulatorul în zone separate. Tratează tranzitul dintre ele ca un canal controlat,
terminat într-un segment de acces/DMZ în arhitecturi industriale mai ample.

1. Configurează un VPN administrat și firewall care permit numai clientului
   desemnat să ajungă la portul 5443 al VM gateway. Păstrează TCP 5000 pe loopback.
2. Într-o modificare viitoare de cod, oferă adrese explicite pentru bind și
   destinație; cere o adresă VPN privată și respinge implicit bind-ul public.
   Folosește SAN cu numele DNS privat al gateway-ului și verifică acel nume.
3. Păstrează TLS 1.3/mTLS, RBAC și CRL deasupra VPN-ului. Tunelul delimitează
   rețeaua; drepturile comenzii rămân la gateway. Distribuie doar activele
   fiecărei VM, cu CA separat și procedură de publicare pentru CRL.
4. Înainte de utilizare, verifică regulile din ambele direcții, lipsa rutei către
   alte active OT, revocarea, auditul centralizat și comportamentul la căderea
   tunelului. Nu conecta prototipul la echipamente reale.

Nu s-au implementat VPN, SSH sau bind pe interfețe externe.

## Repere tehnice

- [ISA/IEC 62443-3-2, zone și canale](https://www.isa.org/getmedia/661c718f-8e64-446d-acf9-2c6286db1b33/isa-62443-3-2-preview.pdf)
  și [62443-3-3, cerințe de securitate ale sistemului](https://www.isa.org/getmedia/d73509e9-b626-4709-a406-be6fc7616b79/ISA-62443-3-3_Preview.pdf):
  repere pentru segmentare, autentificare, controlul utilizării și evenimente.
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final): referință
  pentru delimitarea zonelor OT și riscurile accesului de la distanță.
- [NIST SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final): referință
  pentru configurarea TLS. Profilul didactic TLS 1.3 exclusiv nu reproduce
  profilul federal de compatibilitate TLS 1.2 și nu demonstrează validare FIPS.
- [Python ssl](https://docs.python.org/3.11/library/ssl.html#ssl.VERIFY_CRL_CHECK_LEAF):
  mecanismul folosit pentru verificarea listei de către OpenSSL.

Laboratorul ilustrează controale inspirate de aceste repere; nu este o certificare
ISA/IEC 62443 sau o evaluare formală de conformitate NIST.
