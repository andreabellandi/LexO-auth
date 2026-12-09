# Stato implementazione — incremento 0.14.0

Aggiornamento del 9 dicembre 2026 per l'integrazione con LexO-server. Il catalogo
e lo staging accettano anche `TEXT`, `CORPUS` e `WORDNET`. Flyway V7 estende
i vincoli sui tipi mantenendo righe e assegnazioni esistenti. Assegnazioni,
revoche e catalogo continuano a identificare la risorsa tramite IRI esatta.
Il contratto HTTP e OpenAPI sono aggiornati. La matrice dei ruoli resta
invariata.

Data: 10 ottobre 2026. Richiesta utente: iniziare il backend; sviluppare solo LexO-auth,
non modificare LexO-server. Repository nuovo in `/Users/andrea/NetBeansProjects/LexO-auth`.

| Area | Stato | Consegna |
|---|---|---|
| Foundation | Implementata | Java21/Boot4.1.1, Maven, Flyway V1–V7, creazione DB locale, installazione web/API monouso, schema, configurazione DB validata prima di pool/migrazioni, CLI admin, Docker/Compose/CI |
| Identità | Funzionante | Argon2id configurabile, throttling persistente/backoff, HMAC di stato indipendente, setup monouso, JWT RS256, JWKS, refresh/replay, sessioni e revoche reali, CSRF; rifiuti claim/header JWT verificati via HTTP |
| Utenti | Implementata e verificata via HTTP | Quattro ruoli, CRUD/ETag, filtri username/ruolo/stato e paginazione coerente, validazione uniforme, delete logica/idempotente, password reset, If-Match concorrente, serializzazione ultimo admin |
| Autorizzazione | Verificata lato Auth | Catalogo upsert/deactivate e sync completa atomica con staging/timeout/revisioni; matrice4 ruoli/5 operazioni, grant/revoke, match esatto, ruolo live, ALL, filter batch |
| Sessioni amministrative | Implementate | Lista paginata, revoca una/all atomica e idempotente, diagnostica jti revocati con cursor |
| Presenza | Estensione globale implementata | Nome e stato ACTIVE/IDLE per tutti i ruoli e senza risorse; inattivi visibili fino all'ultima sessione valida, heartbeat distinto dall'attività, aggregazione multi-sessione, polling senza scritture; guida frontend e migrazione V5 |
| Audit | Backend implementato | Ingest batch atomico/idempotente, canonico e sanificato; history propria/globale con cursor e READ live su tutte le root; eventi amministrativi atomici, before/after profili e rifiuti HTTP sanitizzati inclusi body anticipati, CORS e firewall |
| Retention | Implementata | Job configurabile e serializzato fra istanze; batch, log aggregati dopo commit, audit/sicurezza/ledger/sessioni/contatori; refresh conservati finché la sessione può essere usata |
| Metriche | Implementate | Counter richiesti lato auth, gauge live sessioni/online, conteggio dopo commit e nessuna label identificativa |
| OpenAPI | Implementata per API presenti | Documento3.1 statico e test di corrispondenza alle route |
| Recovery e guasti DB | Verificati localmente | Timeout pool/driver/query validati; rollback query, restore DB/chiavi in ambiente separato, revoche/replay preservati, outage fisico503 e recupero senza riavvio Auth |
| Rotazione chiavi | Implementata e verificata localmente | Overlay Compose RSA/service indipendenti; JWK pubbliche precedenti validate; continuità sessioni/revoche/CSRF/cursor, firma con nuova privata e ritiro immediato delle vecchie credenziali |
| Adattamento LexO-server | Non eseguito | Escluso dall'utente; working tree non modificato |
| End-to-end con GraphDB | Non verificato | Richiede adattamento server e ambiente dedicato |
| Storico RDF configurabile | Pianificato, non implementato | Requisito del 10 ottobre: SECURED con/senza storico; STANDALONE solo senza storico; [piano e criteri H01–H07](HISTORY_CONFIGURATION_PLAN.md) |

## Lavoro residuo per la v1

- Applicare il nuovo [piano dello storico RDF opzionale](HISTORY_CONFIGURATION_PLAN.md)
  alla futura integrazione e alla matrice di deploy/test. Il flag risiederà in
  LexO-server, il cui adattamento resta fuori dal perimetro attualmente autorizzato.
- Completare guasti di rete e limiti sotto carico; amministrazione utenti
  A03–A05, body/CORS/firewall e outage PostgreSQL locale sono coperti.
  Access expiry/refresh reali e logout-all/reset/disable via HTTP ora verificati.
  Scadenze idle/assolute verificate con timestamp di fixture; presenza verificata
  anche con attesa reale della soglia di inattività configurata a30s;
  CSRF di login/refresh/logout coperto, senza eseguire un frontend reale.
  A15, A23–A30 e A33 verificati su API Auth; enforcement Server resta fuori perimetro.
- Export/anonimizzazione secondo policy privacy, cifratura/storage/promozione
  e obiettivi di recovery produzione; restore DB/chiavi in ambiente di prova verificato.
- Benchmark della retention su grandi volumi e crash/restart durante la pulizia;
  le prove di concorrenza/rollback su PostgreSQL sono incluse nel quarto incremento.
- Benchmark Argon2 e limiti sotto carico; eventuale denylist password offline.
- Performance e resilienza, kill/restart durante refresh/ingest e rotazione
  distribuita fra più istanze; sovrapposizione/ritiro RSA e service su Compose locale verificati.
- Validatore OpenAPI completo/springdoc compatibile, formatter/lint, scanner dipendenze/SAST/segreti CI.
- Deployment produzione TLS/ACL e verifica remota CI; la build e il Compose locale sono verificati.
- Completamento della matrice A01–A40 e dei test L/P/S nel rispettivo perimetro;
  integrazione con LexO-server esclusa dall'utente.

PostgreSQL18 è accettato dall'utente e il riferimento di Compose/Testcontainers/CI.
Non è richiesta una verifica PostgreSQL17.

Le API non implementate non restituiscono successi simulati: sono negate dalla policy.
Non ci sono TODO operativi usati come sostituti di controlli implementati o mock in produzione.

## Consegna del terzo incremento

Precedenti commit: `8cc0ade` e `11cc91b`. Incremento0.3.0: nessuna nuova route REST;
completate protezioni/metriche delle API già presenti, migrazione V3, nuova chiave di
stato, costi Argon2 configurabili e before/after delle patch profilo. Aggiunti14 test:
**70 test superati** (20 unitari/contratto,50 integrazione con PostgreSQL18.6 via Docker).
Build multistage e Compose reale verificati; smoke HTTP/CLI ripetibile comprende
startup senza account, bootstrap idempotente, CSRF/setup/login, JWKS, autorizzazione,
proxy, presenza/audit, riavvio del processo e logout. CI aggiornata con lo stesso smoke,
ma non ancora eseguita da GitHub. LexO-server non modificato.

## Quarto incremento — 0.4.0

Precedenti commit: `8cc0ade`, `11cc91b`, `a287625`. Nessuna nuova route REST.
Job retention attivo per default con soglie validate, Flyway V4 per indici,
configurazione JAR/Compose e gestione di refresh/logout/revoche concorrenti con la pulizia.
**85 test superati** (23 unitari/contratto, 62 integrazione PostgreSQL18.6).
Aggiunti 15 test (3 configurazione, 12 integrazione); verifiche e limiti
in [TEST_REPORT.md](TEST_REPORT.md). Il piano dello storico opzionale è incluso,
mentre il selettore LexO-server resta non implementato e fuori perimetro.
Build Docker e smoke Compose con job schedulato reali: PASS; risorse di prova
rimosse. La CI include lo smoke retention, ma non è stata eseguita da GitHub.

## Quinto incremento — 0.5.0

Precedenti commit: `8cc0ade`, `11cc91b`, `a287625`, `d60d0fe`.
Nessuna nuova route REST o migrazione DB. Separati correlazione richiesta e limite
body; audit esterno a entrambi i rifiuti body/CORS. Buffer limitato prima del parsing
copre anche body chunked e trailing. Preflight dei servizi interni esclusi dal browser;
firewall e guasti inattesi restituiscono problem sanificati con status coerenti.
Aggiunti 19 test: 10 unitari (body/fault injection) e 9 integrazione PostgreSQL.
**104 test superati** (33 unitari/contratto, 71 integrazione PostgreSQL18.6),
build e smoke Docker con body chunked/CORS reali: PASS; risorse di prova rimosse.
Verifiche e limiti in [TEST_REPORT.md](TEST_REPORT.md). LexO-server non modificato;
il selettore dello storico rimane pianificato.

## Sesto incremento — 0.6.0

Precedenti commit: `8cc0ade`, `11cc91b`, `a287625`, `d60d0fe`, `7a54d9c`.
Nessuna nuova route REST, migrazione o chiave. Attese finite configurabili per pool,
validazione connessioni, driver e query; vietati override dei timeout nella JDBC URL.
La prova fisica ha individuato un500 all'apertura della transazione durante outage:
`CannotCreateTransactionException` ora produce503 nei filtri e nell'advice MVC,
senza alterare un rifiuto precedente quando anche l'audit non può persistere.
Aggiunti8 test: 3 configurazione, 3 boundary HTTP, 2 integrazione timeout/rollback.
**112 test superati** (39 unitari/contratto,73 integrazione PostgreSQL18.6).
Build Docker e smoke `--retention --recovery`: PASS. Snapshot di tutte le tabelle,
restore su nuovo DB e copie dei secret, sessioni/revoche/audit/JWKS conservati,
outage503/readiness DOWN/liveness UP, riconnessione e replay refresh verificati.
Container, network e volume di test rimossi. [TEST_REPORT.md](TEST_REPORT.md)
riporta evidenze e limiti: P08 PASS locale, A31 PASS lato Auth e integrazione Server
NOT_RUN. CI aggiornata; esecuzione remota NON_RUN. LexO-server invariato.

## Settimo incremento — 0.7.0

Precedente commit: `2572649`. Nessuna nuova route REST, migrazione o chiave richiesta
al deploy base. Overlay opzionali per RSA pubbliche precedenti e service key precedente,
utilizzabili singolarmente o insieme. JWK private/deboli, kid vuoti/duplicati e
metadati incompatibili impediscono l'avvio; il JWKS normalizza le pubbliche importate.
Aggiunti14 test crittografici/configurazione: overlap access/setup, firma nuova,
ritiro, normalizzazione,9 configurazioni non valide, JWT none/HS256 respinti.
**126 test superati** (53 unitari/contratto,73 integrazione PostgreSQL18.6).
Build Docker e smoke `--retention --rotation --recovery`: PASS. Sessioni e revoche
conservate, entrambe le service key ammesse durante overlap, refresh firmato dalla
nuova privata, vecchie credenziali negate dopo il ritiro; cursor e CSRF ancora validi.
Restore e outage verificati anche dopo rotazione. Ritentata solo lettura pubblica
JWKS per attendere l'avvio del proxy ricreato; nessun retry delle mutazioni.
La procedura documenta attese di scadenza e coordinamento; lo smoke usa solo fixture
e ritira subito le vecchie chiavi per provarne il rifiuto. CI aggiornata ma NON_RUN
da GitHub; rotazione multi-istanza e produzione non verificate. LexO-server invariato.

## Ottavo incremento — 0.8.0

Precedente commit: `2fe44ca`. Nessuna nuova route REST, migrazione, variabile o
chiave. La validazione DB precede la creazione dei bean ordinari: timeout fuori
intervallo o incompatibili e override connectTimeout/socketTimeout nella JDBC URL
vengono respinti prima di pool/Flyway, anche nel JDBC URL specifico di Hikari.
Aggiunti18 test:8 di avvio,9 integrazione HTTP (3 revoche,6 CSRF),1 scadenza reale
con access TTL60s in contesto PostgreSQL separato. **144 test superati**
(61 unitari/contratto,83 integrazione PostgreSQL18.6).
Scadenza effettiva nega me/introspection; refresh produce nuovo jti e stesso sid.
Logout-all/reset/disable revocano tutti i ledger e sessioni anche dopo rotazione
refresh; rifiuti CSRF non consumano credenziali né invalidano la sessione.
Build Docker e smoke completo PASS, inclusi due avvii negativi senza pool/migrazioni.
Risorse di prova rimosse; stato e limiti in [TEST_REPORT.md](TEST_REPORT.md).
CI include automaticamente lo smoke esteso; esecuzione GitHub NON_RUN.
LexO-server invariato; piano dello storico opzionale ancora fuori implementazione.

## Nono incremento — 0.9.0

Precedente commit: `87c68cb`. Nessuna nuova API REST, chiave, variabile o migrazione.
Scadenze assolute/idle della sessione valutate con clock PostgreSQL nella query
di autenticazione live, coerentemente con elenco sessioni/presenza/metriche.
Aggiunti19 test: scadenze e rinnovi limitati al termine assoluto, heartbeat con
soglia15s e due sessioni, presenza senza scritture durante polling, CSRF login/logout
e logout cookie idempotente. **163 test superati** (61 unitari/contratto,
102 integrazione PostgreSQL18.6), inclusa la scadenza effettiva JWT60s.
A34–A36/A39 ora PASS locale lato Auth; finestre15s/90s e scadenze lunghe verificate
con timestamp controllati, senza frontend/browser reale o attesa12 ore/7 giorni.
Build Docker0.9.0 e smoke completo retention/rotation/recovery PASS;
container/network/volume di prova rimossi. Esiti e limiti nel
[TEST_REPORT.md](TEST_REPORT.md). CI remota NON_RUN; LexO-server invariato.

## Decimo incremento — 0.10.0

Precedente commit: `a52f614`. Incremento di verifica, senza modifiche Java di
produzione, schema, nuove route o variabili. Aggiunti62 scenari HTTP/PostgreSQL
per JWT con claim/header errati/mancanti, service key senza identità utente,
matrice dei4 ruoli/5 operazioni, confronto esatto URI e grant/ruoli live.
**225 test superati** (61 unitari/contratto,164 integrazione PostgreSQL18.6).
A15, A23–A30 e A33 ora PASS locale lato Auth; enforcement Server/GraphDB escluso.
Lo smoke aggiunge la sequenza reale EDITOR→VIEWER con grant/revoca sullo stesso
JWT, check ALL e filter/introspection. Build Docker e smoke completo
retention/rotation/recovery PASS, risorse di prova rimosse.
Asserzioni array JSON corrette dopo i primi29
fallimenti dei test, poi verifica mirata e suite completa PASS.
Esiti e limiti in [TEST_REPORT.md](TEST_REPORT.md). CI remota NON_RUN;
LexO-server invariato, piano dello storico opzionale ancora fuori implementazione.

## Undicesimo incremento — 0.11.0

Precedente commit: `a47adeb`. Requisito utente aggiunto il10 ottobre: icone globali
degli utenti loggati, trasparenti quando inattivi, senza associazione a risorse.
Nuovo POST `/api/v1/presence/activity`; GET online include displayName e status,
conservando gli inattivi fino a revoca/scadenza dell'ultima sessione. Heartbeat
non simula attività umana; aggregazione ACTIVE solo se una stessa sessione ha
entrambi i segnali recenti. Soglia idle configurabile default120s (30–86400),
Flyway V5 per attività; auth_online_users conta anche gli inattivi loggati.
Il vecchio criterio A35 di rimozione dopo90s è sostituito dal nuovo requisito.
Frontend da collegare alle API secondo [PRESENCE_FRONTEND.md](PRESENCE_FRONTEND.md).

Aggiunti21 test: **246 test superati** (65 unitari/contratto,181 integrazione
PostgreSQL18.6), compresi upgrade V4→V5 con sessioni esistenti, quattro ruoli senza
grant, sessioni multiple, logout/reset/disabilitazione/delete/scadenze, nessun
rinnovo delle sessioni e attesa reale31s per il passaggio ACTIVE→IDLE.
Build Docker e smoke completo retention/rotation/recovery PASS, compresa la
sequenza presenza ACTIVE→IDLE→ACTIVE e ultimo logout via HTTP reale.
Container/network/volume di prova rimossi; CI remota NON_RUN.
Verifiche e limiti sono riportati in [TEST_REPORT.md](TEST_REPORT.md).
LexO-server invariato; nessun frontend realizzato né presenza per risorsa.

## Dodicesimo incremento — 0.12.0

Precedente commit: `a1c056f`. Completata la matrice HTTP amministrativa A03–A05;
GET /users aggiunge filtri combinati username esatto/ruolo/stato, totale e pagina
in snapshot coerente. Letture ricontrollano il ruolo live. Creazione/PATCH usano
la stessa validazione di nome/email; DTO con campi sconosciuti, enum numerici o
numeri/booleani al posto di stringhe vengono respinti. Nessuna nuova route,
migrazione, chiave o variabile. La presenza globale del precedente incremento
rimane coperta dalla suite completa.

Aggiunti72 test: **318 test superati** (66 unitari/contratto,252 integrazione
PostgreSQL18.6). Verificati CRUD dei4 ruoli, Location/ETag, username riservati
anche dopo delete, idempotenza/delete logica/revoca, filtri/paginazione, whitelist
campi/tipi, validazione comune, rollback di promozione+rename fallito,8 route
negate ai3 ruoli ordinari, If-Match concorrente e cambio ruolo live.
Email legacy non conformi non impediscono disable o correzione del profilo.
Build Docker finale e smoke completo retention/rotation/recovery PASS, compresi
filtri/rifiuti/conflitti versione via HTTP reale. Il primo download Maven è stato
interrotto; build ripetuta con successo. Risorse di prova rimosse; CI remota NON_RUN.
Verifiche Docker e limiti in [TEST_REPORT.md](TEST_REPORT.md). LexO-server invariato.

**LexO-auth completo: NO. Adattamento LexO-server completo: NO (fuori perimetro).
Integrazione end-to-end verificata: NO.** L'incremento è verificato nel solo backend
Auth e nel suo deploy locale; non è un rilascio v1 pronto alla produzione.

## Tredicesimo incremento — 0.13.0

Database PostgreSQL locale mancante creato prima di pool/Flyway con lock condiviso
e owner applicativo; possibile credenziale CREATEDB separata. DB esistente
riutilizzato senza DDL; errori non relativi a DB assente interrompono l’avvio.
V6 conserva stato installazione, hash/scadenza del codice e marcatore completato.
Prima installazione tramite due API e pagina `/install.html`, codice locale0600
monouso/scadente, CSRF/CORS, limite IP persistente e creazione admin/audit/chiusura
atomica. CLI create-admin compatibile; rinnovo locale renew-installation-code.
Quattro ruoli invariati, nessuna utenza o password predefinita.
[Procedura e requisiti PostgreSQL](FIRST_INSTALLATION.md).

Verifiche finali:369 test PASS (84 unitari/contratto,285 PostgreSQL/HTTP),
Docker multistage e smoke Compose completo PASS con creazione DB, installazione
REST, restart, rotazione, restore e outage. Modulo web verificato nel browser.
Codice scaduto durante attesa del lock respinto tramite clock_timestamp().

## Quattordicesimo incremento — 0.14.0

Precedente commit40078d6. Completato il ciclo della prima installazione: parsing
CLI prima di Spring/rete, nomi utente che coincidono con comandi, username
separato o con =, rifiuto di chiamate ambigue senza eco dei dati. La CLI iniziale
rispetta il marcatore permanente, anche se i ruoli vengono alterati esternamente.
TTL/limiti installazione validati prima del provisioning DB; timeout esplicito
anche sulla query che prepara il DDL. Nessuna nuova API o migrazione.
Verificati file del codice perso, installazione web disabilitata con CLI ancora
disponibile, CLI/processo Docker per rinnovo, codice precedente respinto e
rinnovo dopo completamento che non ricrea il file. Esiti finali nel rapporto test.

Verifiche finali:391 test PASS (103 unitari/contratto,288 PostgreSQL/HTTP),
Docker multistage e smoke completo PASS, inclusi tre avvii negativi aggiuntivi
e rinnovo CLI reale. Risorse di prova rimosse, working tree LexO-server invariato.
Rimangono i collaudi di carico/CI/produzione e le integrazioni elencati sopra;
la prima installazione è completata e verificata nel perimetro Auth.
