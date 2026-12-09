# Rapporto verifiche — 10 ottobre 2026, incremento0.14.0

Aggiornamento del 9 dicembre 2026 per il catalogo esteso. `mvn clean verify`
con Temurin 21 e PostgreSQL 18 via Testcontainers ha superato **392 test**,
senza errori, fallimenti o skip (103 unitari, 289 di integrazione).
Il nuovo test passa da staging e finalizzazione della migrazione V7, poi
verifica via HTTP il filtro delle risorse e i grant ALL per testi, corpora
e WordNet. I test di provisioning verificano l'installazione di tutte e sette
le migrazioni e l'idempotenza del riavvio.

Quattordicesimo incremento: `mvn clean verify` **391 test PASS**,0 errori,
0 fallimenti e0 saltati:103 unitari/contratto,180 AuthIntegrationIT,
71 UserAdministrationIT,7 DatabaseProvisioningIT,28 InstallationIT,
1 PresenceExpiryIT e1 TokenExpiryIT. Temurin21/macOS arm64, PostgreSQL18
in container sacrificabili. Verifica mirata:27 unitari e36 integrazione PASS.
Aggiunti22 casi rispetto al0.13.0:15 parsing CLI,4 startup invalidi prima dei
bean di rete e3 integrazione (2 installazione,1 procedura disabilitata).

- Selezione comando separata dai valori: username create-admin oppure
  renew-installation-code crea l’admin richiesto. Username con = e proprietà
  Spring prima/dopo il comando ammessi. In assenza di comandi CLI si avvia il server.
- Comandi sconosciuti/duplicati, username mancante/vuoto/duplicato/malformato,
  opzioni username fuori contesto e password in argomenti respinti senza eco.
- TTL fuori intervallo e limiti invalidi interrompono il preflight prima dei
  bean di rete, pool, provisioning e migrazioni. Tutte le query di provisioning
  hanno un timeout esplicito, oltre ai timeout connessione/socket già presenti.
- Marcatore completato con tutti gli admin alterati a VIEWER: CLI/REST/rinnovo
  non riaprono la prima installazione. File del codice perso prima del completamento:
  rigenerazione locale, vecchio codice respinto, nuovo valido, nessuna creazione parziale.
- INSTALLATION_ENABLED=false e DB senza utenti: statusfalse, POST409 senza
  utente/audit di creazione/marcatore alterato; bootstrap locale funziona e chiude.

Docker multistage0.14.0 e smoke Compose completo **PASS**. Processi con CLI
ambigua, password in argomento e TTL invalido terminano prima di Hikari/Flyway,
senza eco del segreto sintetico. Rinnovo CLI reale: codice sostituito, precedente
respinto401, creazione201, ripetizione409, rinnovo dopo completamento senza file.
Superati anche bootstrap idempotente, password-change/login/JWKS, presenza,
amministrazione utenti, autorizzazione live, retention, restart, rotazione,
restore di tutte le tabelle, outage503 e recupero/replay. Container/network/volumi
di prova rimossi; nessun DB condiviso usato. Sintassi Python/JSON, Compose config
e git diff --check PASS. CI remota e collaudi di produzione non eseguiti.
LexO-server non modificato; nessuna nuova route, migrazione o parametro richiesto.

## Rapporto precedente — 0.13.0


Tredicesimo incremento: `mvn clean verify` finale **369 test PASS** (84 unitari/
contratto e285 integrazione),0 errori/fallimenti/saltati, Temurin21/macOS arm64,
PostgreSQL18 tramite Testcontainers.179 AuthIntegrationIT,71 UserAdministrationIT,
7 DatabaseProvisioningIT,26 InstallationIT e2 prove reali di scadenza/presenza.
Verifica iniziale368 PASS; aggiunto poi il caso di scadenza sotto lock.

Nuovi controlli:18 unitari sul provisioning,7 PostgreSQL sul database e25 sulla
prima installazione HTTP/servizio, più1 scadenza sotto lock:

- Preflight prima dei bean e Flyway: DB assente creato e6 migrazioni, secondo
  avvio senza migrazioni. Login CREATEDB senza superuser, proprietario corretto,
  riavvio con CREATEDB rimosso; credenziale distinta da file e owner applicativo.
- CREATEDB assente/errore42501, password applicativa errata/28P01, errori
  sanificati senza cause; due avvii concorrenti e URL Hikari prevalente.
- Host locali IPv4/IPv6, porta/TLS conservati, host Docker ammesso esplicitamente;
  host remoti/URL ambigui/credenziali/query che cambiano destinazione rifiutati;
  provisioning disattivato senza connessioni.
- Codice casuale locale0600 con hash/scadenza DB; status contiene soltanto il
  booleano. Creazione201/Location/ETag, ADMINISTRATOR/mustChangePassword,
  nessun JWT/sessione/segreto, file consumato e marcatore completato.
- Codici assenti/malformati/errati/scaduti, rinnovo e invalidazione vecchio
  codice, restart che conserva la scadenza e sostituzione di quello scaduto.
- CSRF/origine/Fetch Metadata, CORS header limitato alle sole API installazione;
  dati/campi riservati/coercizioni rifiutati, rollback collisione username.
- Due POST concorrenti e POST/CLI concorrenti: un admin e un audit. Admin
  disabilitato/DELETED non riapre l’installazione; upgradeV5 con adminDELETED
  chiuso daV6. Codice inutilizzabile come credenziale utente/servizio.
- Limite persistente IP, Retry-After, restart e secondo IP; audit senza codice/
  password/CSRF. File pubblico/symlink rifiutati senza riscrivere il target.
- Risorse statiche installazione pubbliche, altre route chiuse; login con primo
  cambio obbligatorio e successivo accesso amministrativo ordinario.

Build Docker multistage iniziale e finale **PASS**; Compose isolato con PostgreSQL
inizializzato con il solo DB di manutenzione: LexO-auth ha creato il DB applicativo
prima di Flyway. Pagina `/install.html` aperta nel browser: script/CSS e fetch
status funzionanti, modulo con codice/nome/password visibile. Flusso completo
REST verificato con code/cookie/header in memoria, senza stamparli.
Smoke completo iniziale e finale **PASS**: installazione201, riuso409, file eliminato,
CLI idempotente, password-change/login/JWKS, autorizzazione/presenza/utenti,
body/CORS, retention, restart e logout, overlap/ritiro RSA e service key,
backup/restore di tutte le tabelle (inclusa installation_state), outagePostgreSQL
503/readinessDOWN/livenessUP e recupero, replayrefresh. Volumi sacrificabili rimossi.

Le correzioni iniziali hanno riguardato fixture MockMvc con header/cookie duplicati,
cast SQL di test e copia della lista CORS; suite mirata finale32 integrazione PASS.
La revisione finale usa clock_timestamp() dopo acquisizione del lock, evitando
che now() conservi l’istante iniziale della transazione per un codice appena scaduto.

Sintassi Python/JSON, corrispondenza OpenAPI/route, Compose config e
`git diff --check`: PASS. Guida JAR/Compose/frontend aggiornata.

LexO-server invariato. Non installato/configurato un PostgreSQL di produzione,
nessun DB condiviso modificato, nessun frontend esterno o GraphDB adattato.
Rimangono i limiti/perimetri del rapporto precedente e dello stato implementazione.

## Rapporto precedente — 0.12.0


Dodicesimo incremento: `mvn clean verify` **PASS**,318 test,0 errori,0 fallimenti,
0 saltati:66 unitari/contratto,179 AuthIntegrationIT,71 UserAdministrationIT,
1 PresenceExpiryIT e1 TokenExpiryIT. Temurin21/macOS arm64, PostgreSQL18.6 via
Testcontainers, cache Maven isolata. LexO-server invariato; nessun DB condiviso
né GraphDB. Nessuna nuova route REST, migrazione, chiave o variabile.

GET /users aggiunge filtri opzionali username esatto case-insensitive, role e
state, combinati con AND prima di total/paginazione. Letture amministrative
ricontrollano l'identità live e usano REPEATABLE_READ per profilo/grant/lista/count.
Creazione e PATCH (solo campi forniti) condividono validazione displayName/email:
eliminata la diversa semantica fra @Email di creazione e regex della modifica. Nome/email solo spazi
non validi; null continua a significare assenza/rimozione del campo opzionale.
DTO espliciti rifiutano campi sconosciuti, enum numerici e conversioni automatiche
numeri/booleani→testo; mappe audit preservano dati dinamici e precisione numerica.

72 nuovi test, di cui71 PostgreSQL/HTTP e1 contratto OpenAPI:

- 4 ruoli: create201/Location/ETag, GET, PATCH con null e username canonico,
  attributi/versioni/grant corretti, hash Argon2id non esposto, login ordinario,
  delete logica con revoca, GET del profilo DELETED, delete ripetuta senza doppio
  audit e impossibilità di riattivazione tramite PATCH.
- 8 ruoli non validi (quinto ruolo, minuscolo, vuoto, indice come numero/stringa,
  array, oggetto, null) e6 campi sconosciuti/riservati:400, nessuna creazione.
- 9 profili/tipi non validi verificati sia in create sia in PATCH;1 email valida
  su dominio locale accettata con la stessa regola in entrambi;2 campi oltre
  i limiti120/254 respinti senza mutazioni.1 profilo legacy con email accettata
  dalla vecchia regex: disable/revoca e successiva correzione restano consentiti.
- 4 collisioni case-insensitive su create/rename, account ACTIVE/DELETED:
  409 USERNAME_ALREADY_EXISTS, nessun cambiamento di versioni, grant o audit,
  incluso rollback della promozione ad ADMIN prima di un rename duplicato.
- 1 filtri combinati applicati prima di conteggio/paginazione, stato DELETED,
  pagina vuota e attraversamento ordinato senza duplicati;8 parametri non validi
  (limiti, quinto ruolo, stato non ammesso, username/sintassi SQL) respinti400.
- 3 ruoli non amministrativi negati sulle8 route amministrative, senza modifiche;
  10 PATCH di campi riservati/stato/tipo non valido e7 If-Match mancanti o
  malformati (anche overflow) respinti.3 get/patch/delete su UUID inesistente404.
- 1 concorrenza HTTP con lo stesso If-Match:un200/un409, una sola versione e
  un solo audit; successivo aggiornamento valido e vecchia versione ancora negata.
- 1 promozione/demozione sullo stesso Bearer: grant rimossi, ruolo/autorizzazione
  live, authz_version e audit coerenti.1 autocancellazione/ultimo admin negati.
- 1 create con root assente/inattiva o grant ADMIN: nessuna creazione parziale.
- 1 OpenAPI: filtri tipizzati e risposta UserPage con size limitata a100.

Verifica mirata iniziale:3 contratti e65 test UserAdministrationIT PASS;
aggiunti poi5 casi di limite/UUID inesistenti: suite completa317 PASS.
Revisione finale: la validazione PATCH viene applicata ai soli campi forniti,
così email legacy non conformi non bloccano cambi di ruolo/stato. Aggiunto il caso
di disabilitazione e correzione; suite completa finale318 PASS.
La prima compilazione ha rilevato il vecchio namespace Jackson della feature enum;
corretto usando EnumFeature di Jackson3 prima di eseguire i test.
Rifiuti verificati senza stampare token/password/hash o snapshot sensibili.
Log: `/private/tmp/lexo-auth-twelfth-{focused,verify,verify-final}.log`.

Build Docker: primo tentativo fermato da download Maven troncato (JNA e JBoss
Logging), non da compilazione; ripetizione PASS. Build finale0.12.0 PASS.
Smoke completo `--retention --rotation --recovery` PASS anche sull'immagine finale,
progetto isolato `lexo-auth-twelfth-test`, loopback18081. Le nuove prove HTTP reali
verificano filtri combinati/case-insensitive prima del totale, ruolo numerico e
profilo/campo riservato respinti senza modifiche, PATCH valido e If-Match obsoleto409.
Superati anche presenza ACTIVE/IDLE, autorizzazione live, bootstrap/setup/JWKS,
body/CORS, retention schedulata, riavvio/logout, overlap/ritiro RSA e service key,
restore di tutte le tabelle/chiavi, outage PostgreSQL503/readiness DOWN/liveness UP,
recupero senza riavvio Auth e replay refresh. Container/network/volume rimossi.
Log: `/private/tmp/lexo-auth-twelfth-{build-final,smoke-final,cleanup-final}.log`;
tentativo fallito e ripetizione in `twelfth-build.log`/`twelfth-build-retry.log`.
Python/JSON syntax, Compose config e `git diff --check`: PASS. OpenAPI0.12.0 aggiornata.
CI usa automaticamente lo smoke esteso; esecuzione remota NON_RUN. Frontend,
Server/GraphDB, guasti di rete distribuiti, performance/crash/scanner e altre
verifiche residue NON_RUN; non si dichiara la release v1 completa.

## Evidenze dell’undicesimo incremento — 0.11.0

Undicesimo incremento: `mvn clean verify` **PASS**,246 test,0 errori,0 fallimenti,
0 saltati:65 unitari/contratto,179 AuthIntegrationIT,1 PresenceExpiryIT e1
TokenExpiryIT. Temurin21/macOS arm64, PostgreSQL18.6 via Testcontainers, cache
Maven isolata. LexO-server invariato; nessun DB condiviso o GraphDB.

Estensione richiesta dall'utente: presenza globale degli utenti loggati con
nome e stato ACTIVE/IDLE, senza associazione a risorse. POST activity è nuovo;
GET online aggiunge displayName/status e mantiene gli inattivi in elenco finché
esiste una sessione valida. La vecchia esclusione A35 dopo90s senza heartbeat
è superata dal nuovo requisito. Il gauge online conta anche gli inattivi.

21 nuovi test:

- 3 configurazione: default120s, override, limiti30–86400s;1 contratto OpenAPI
  per campi pubblici/stati e activity senza body.
- 4 ruoli senza grant URI: stesso elenco globale, nome visualizzato e soli quattro
  campi pubblici, senza email o identificatori di sessione.
- 1 heartbeat/polling conserva IDLE senza inventare attività, activity ripristina
  ACTIVE, chiamate ravvicinate non aggiungono scritture; nessun rinnovo di sessione.
- 1 aggregazione multi-sessione: connessione e attività devono appartenere alla
  stessa sessione, nessun duplicato, logout parziale conserva l'icona, ultimo logout
  la rimuove.1 tentativo di indicare altri user/session ID nel body modifica solo
  la propria sessione.1 refresh non ripristina l'attività umana.
- 6 fine sessione inattiva: logout, reset, disable, delete, scadenza assoluta e
  idle; icona rimossa, metriche coerenti e activity con il vecchio token negata.
- 1 autenticazione: nessun Bearer/setup/service key non possono usare le API
  pubbliche di presenza come una sessione ordinaria.
- 1 migrazione V4→V5 con sessioni esistenti: attività iniziale uguale al login
  originale, heartbeat precedente non scambiato per attività, default sulle nuove
  sessioni e migrazione ripetuta idempotente. Anche empty/V1→latest verifica V5.
- 1 attesa reale31s con soglia idle30s: login ACTIVE, heartbeat dopo la soglia
  mantiene IDLE visibile senza cambiare attività, activity riporta ACTIVE,
  logout revoca la sessione e un nuovo login non produce icone duplicate.

Estesi anche i test esistenti di scadenza/heartbeat/polling per coprire activity e
il nuovo contratto. I casi lunghi di scadenza sessione e soglia120s usano timestamp
controllati PostgreSQL; la soglia30s e la scadenza JWT60s attendono il tempo reale.
Nessun frontend/browser, WebSocket o SSE eseguito. Guida in
[PRESENCE_FRONTEND.md](PRESENCE_FRONTEND.md). Log Maven:
`/private/tmp/lexo-auth-presence-verify.log`.

Build Docker0.11.0: PASS. Smoke Compose `--retention --rotation --recovery`: PASS,
progetto isolato `lexo-auth-presence-test`, loopback18081. Le nuove chiamate HTTP
reali verificano login ACTIVE, heartbeat conserva IDLE, activity ripristina ACTIVE,
scadenze sessione invariate e rimozione dopo l'ultimo logout. Timestamp di inattività
controllato solo nel DB di prova. Superati anche tutti gli scenari precedenti:
bootstrap/setup/login/JWKS, autorizzazione live, body/CORS, retention schedulata,
riavvio/logout, overlap/ritiro RSA e service key, restore di tutte le tabelle/chiavi,
outage PostgreSQL503 e recupero senza riavvio Auth, replay refresh.
Container/network/volume di prova rimossi. Log:
`/private/tmp/lexo-auth-presence-{build,smoke,cleanup}.log`.
Python/JSON syntax, Compose config e `git diff --check`: PASS.
OpenAPI0.11.0 verificata dal contratto.
CI usa automaticamente lo smoke esteso; esecuzione remota NON_RUN. Performance,
crash distribuiti, Server/GraphDB e altre verifiche residue NON_RUN; la release v1
resta incompleta.

## Evidenze del decimo incremento — 0.10.0

Decimo incremento: `mvn clean verify` **PASS**,225 test,0 errori,0 fallimenti,
0 saltati:61 unitari/contratto,163 AuthIntegrationIT e1 TokenExpiryIT.
Temurin21/macOS arm64, PostgreSQL18.6 via Testcontainers, cache Maven isolata.
LexO-server invariato; nessun DB condiviso o GraphDB. Incremento di verifica,
senza modifiche al codice Java di produzione o allo schema.

62 nuovi scenari PostgreSQL/HTTP:

- 26 envelope JWT firmati con la RSA del test:11 header/claim mancanti,
  issuer/audience/kid/typ/token_use errati, nbf/iat futuri, exp scaduto,
  TTL eccessivo, sub/sid/jti non validi, jti fuori ledger e jku/x5u non fidati.
  Negati401 da me e da introspect/check/filter, anche con service key valida;
  problem sanitizzati senza identità/decisioni/token, sessione legittima intatta.
- 5 Bearer assente, schema errato, envelope malformato, firma alterata e setup
  token: le tre API interne non sostituiscono l'identità utente con la service key.
  Lo stesso controllo accetta il Bearer valido registrato nel ledger.
- 20 combinazioni esplicite ruolo/operazione:4 ruoli × READ/WRITE/LOCK/ROOT_MANAGE/
  ADMIN_ONLY. Root assegnate/non assegnate, motivo di rifiuto e filtro coerenti;
  ADMINISTRATOR privo di grant conserva accesso globale al catalogo attivo.
- 7 URI diverse per prefisso, suffisso, fragment, maiuscole, percent-encoding,
  protocollo e slash finale: registrate nel catalogo, mai equiparate alla root
  autorizzata. Filter conserva ordine e restituisce solo il valore esatto.
- 2 batch grant con root inesistente/inattiva:404, zero assegnazioni parziali,
  zero eventi/versioni aggiunti; check nega quella root e filter la esclude.
- 1 sequenza grant di due root/ripetizione, downgrade EDITOR→VIEWER e revoca:
  audit/versioni idempotenti, WRITE perso immediatamente, READ di tutte le root
  negato dopo revoca, filter/introspection aggiornati con il JWT originale.
- 1 WRITE su due root con grant solo sulla prima:decisione negativa completa,
  mentre la singola root assegnata rimane ammessa e filter restituisce solo quella.

Primo clean verify:29 fallimenti nelle nuove asserzioni jsonPath con `List.of`;
le risposte JSON erano corrette. Sostituite con controlli espliciti di tipo array,
contenuto e ordine, senza cambiare il servizio. Ripetizione mirata29 test PASS,
poi suite completa225 PASS. Log:
`/private/tmp/lexo-auth-tenth-{arrays,verify-final}.log`.

Build Docker0.10.0 PASS. Lo smoke esteso verifica con HTTP reale un EDITOR con una
root, WRITE ALL negato, grant idempotente della seconda root, downgrade a VIEWER,
revoca della prima root e filter/introspection live con lo stesso JWT; logout
nega il token. Cookie admin conservati per gli altri scenari.
Smoke completo `--retention --rotation --recovery`: PASS su progetto
`lexo-auth-tenth-test`, loopback18081. Superati anche preflight DB negativo,
bootstrap/setup/login/JWKS, presenza/profilo/audit, body/CORS, riavvio e logout,
sovrapposizione/ritiro RSA e service key, restore di tabelle/chiavi,
outage PostgreSQL503 e recupero senza riavvio Auth, replay refresh.
Container/network/volume di prova rimossi. Log:
`/private/tmp/lexo-auth-tenth-{build,smoke,cleanup}.log`.
Python/JSON syntax, Compose config, OpenAPI0.10.0 e `git diff --check`: PASS.
Nessuna nuova API REST, chiave, variabile o migrazione. CI usa automaticamente
lo smoke esteso ma esecuzione remota NON_RUN. Browser/Server/GraphDB, performance,
crash e altre verifiche residue non eseguiti; la release v1 resta incompleta.

## Evidenze del nono incremento — 0.9.0

Nono incremento: `mvn clean verify` **PASS**,163 test,0 errori,0 fallimenti,
0 saltati:61 unitari/contratto,101 AuthIntegrationIT e1 TokenExpiryIT.
Temurin21/macOS arm64, PostgreSQL18.6 via Testcontainers, cache Maven isolata.
LexO-server invariato; nessun DB condiviso o GraphDB.

L'autenticazione live valuta scadenze assolute/idle con `now()` PostgreSQL nella
stessa query del ledger, come elenco sessioni/presenza/metriche. Evita un secondo
confronto con il clock Java per lo stato della sessione; JWT e ledger rimangono
entrambi obbligatori. Nessun cambiamento al controllo crittografico dei JWT.

19 nuove verifiche PostgreSQL/HTTP:

- 2 scadenze sessione (assoluta/idle) con JWT e refresh ancora non scaduti:
  me/introspection/heartbeat/refresh401, elenco `active=false`, esclusione dagli
  online e dalle metriche; nessun nuovo token o aggiornamento dei timestamp.
- 1 credenziale refresh scaduta: rinnovo401 senza consumo/nuovi ledger;
  access ancora valido quando la sessione non è scaduta.
- 1 sequenza di tre refresh HTTP: stesso sid/famiglia, jti diversi, catena dei
  replacement e `used_at` aggiornati; idle avanza, scadenza assoluta invariata,
  nuovi refresh limitati al termine assoluto e presenza invariata.
- 1 sequenza A34/A36: due sessioni del VIEWER senza URI, tre heartbeat sulla
  prima, richieste ravvicinate senza nuova scrittura, seconda sessione intatta;
  online globale distinto con soli userId/username; logout prima sessione
  conserva l'utente online, logout dell'ultima lo rimuove.
- 1 A35: heartbeat più vecchio di90s escluso dagli online; due polling non
  aggiornano il timestamp; heartbeat autenticato ripristina la presenza.
- 12 casi CSRF aggiuntivi:6 login e6 logout, oltre ai6 refresh del precedente
  incremento. Header/cookie mancanti, double-submit diverso, MAC alterato,
  Fetch Metadata cross-site e token della sessione sbagliata respinti403.
  Nessun consumo refresh, revoca o nuova sessione; nonce valido ancora
  utilizzabile. Login valido con Referer fallback e same-site ammesso.
- 1 logout cookie con Referer fallback:204 ripetibile, cookie invalidato,
  refresh/access revocati e un solo evento LOGOUT.

Limiti temporali: scadenze sessione/refresh e finestre15s/90s verificate con
timestamp di fixture controllati. Non si attendono12 ore/7 giorni; scadenza reale
JWT60s ripetuta con successo. Nessun browser/frontend reale o drift fra host
simulato. Primo controllo di compilazione fermato da un tipo hash errato nel nuovo
test; corretto prima della suite completa positiva. Log Maven:
`/private/tmp/lexo-auth-ninth-verify.log`.

Build Docker0.9.0 PASS. Smoke Compose `lexo-auth-ninth-test` su loopback18081,
`--retention --rotation --recovery`: PASS. Verificati anche preflight DB negativo,
bootstrap/setup/login, JWKS, presenza/profilo/audit, rifiuti body/CORS, riavvio,
logout, sovrapposizione/ritiro RSA e service key, restore di tabelle/chiavi,
outage PostgreSQL503, recupero senza riavvio Auth e replay refresh.
Container/network/volume di prova rimossi. Log:
`/private/tmp/lexo-auth-ninth-{build,smoke,cleanup}.log`.
Python/JSON syntax, Compose config, OpenAPI0.9.0 e `git diff --check`: PASS.
Nessuna nuova API REST, chiave, variabile o migrazione. CI remota NON_RUN;
carico/crash e integrazione Server/GraphDB restano non verificati. Release v1 incompleta.

## Evidenze dell'ottavo incremento — 0.8.0

Ottavo incremento: `mvn clean verify` **PASS**,144 test,0 errori,0 fallimenti,
0 saltati:16 CoreSecurityTest,8 DatabaseStartupValidationTest,3 DatabaseSettingsTest,
3 SecuritySettingsTest,14 TokenRotationTest,1 OpenApiContractTest,
3 RetentionSettingsTest,6 RequestBodyLimitTest,7 HttpSecurityBoundaryTest,
82 AuthIntegrationIT,1 TokenExpiryIT. Temurin21/macOS arm64, PostgreSQL18.6 via
Testcontainers, cache Maven isolata. Nessun DB condiviso/GraphDB; LexO-server invariato.

18 nuove verifiche:

- 8 startup: URL principale socket/connect e percent-encoded, URL Hikari alternativo
  respinti prima di inizializzare bean che potrebbero aprire connessioni;3 timeout
  zero/incompatibili bloccati nella stessa fase; default/TLS ammessi.
- 3 scenari A21 via HTTP: logout-all, password reset e disable, due sessioni e
  catena refresh già ruotata. Tutti gli access (incluso quello precedente al refresh)
  negati da me/introspection, refresh correnti negati, zero ledger/sessioni non
  revocati dell'utente e sessione dell'admin ancora valida.
- 6 scenari CSRF refresh: header mancante, cookie mancante, double-submit diverso,
  MAC alterato, Sec-Fetch-Site cross-site e CSRF firmato per un'altra sessione.
  Ogni richiesta403 CSRF_INVALID lascia il refresh non consumato e il JWT valido;
  rinnovo successivo legittimo ancora possibile.
- A17 con clock reale: TTL configurato60s, JWT/ledger emessi dal servizio, nessuna
  manipolazione di timestamp o clock. Prima scadenza me/introspection200, dopo
  scadenza401; refresh HTTP valido emette nuovo jti, stesso sid, nuova credenziale
  refresh e access nuovo utilizzabile. Access precedente ancora negato.

Build Docker0.8.0 PASS. Compose `lexo-auth-eighth-test` su loopback18081: smoke
completo PASS. Due processi separati con URL principale/Hikari non ammessi verso
`unreachable.invalid` terminano con il messaggio fisso di preflight; nessun log di
avvio Hikari/Flyway. I log negativi sono analizzati in memoria, senza stamparli.
Superati bootstrap/setup/login/CSRF, proxy, body/CORS, presenza/profilo/audit,
retention, riavvio, logout, rotazione RSA/service, restore, outage503 e replay.
Container/network/volume di prova rimossi. Log:
`/private/tmp/lexo-auth-eighth-{verify,build,smoke,cleanup}.log`.
Python/JSON syntax, Compose config, contratto OpenAPI0.8.0 e `git diff --check`: PASS.
Verifica finale ripetuta:8 test di avvio,1 contratto OpenAPI e1 TokenExpiryIT PASS.
Il confronto delle credenziali refresh usa un esito booleano per non esporle
in un eventuale messaggio di fallimento dell'asserzione.

La suite aggiunge circa un minuto per la scadenza effettiva; i contesti usano
container distinti, mentre TEST_DB_URL indica sempre solo un database sacrificabile
esplicitamente fornito e troncato. Primo tentativo fermato da un errore di dichiarazione
Java nei nuovi test; corretto prima della verifica completa positiva.
Nessuna nuova API REST/migrazione/segreto. CI esegue automaticamente lo smoke esteso,
ma GitHub NON_RUN. Scadenze idle/assolute, matrice HTTP completa, carico, kill durante
refresh/ingest e altri residui rimangono da verificare; release v1 incompleta.

## Evidenze del settimo incremento — 0.7.0

Settimo incremento: `mvn clean verify` **PASS**, 126 test,0 errori,0 fallimenti,
0 saltati: 16 CoreSecurityTest,3 DatabaseSettingsTest,3 SecuritySettingsTest,
14 TokenRotationTest,1 OpenApiContractTest,3 RetentionSettingsTest,
6 RequestBodyLimitTest,7 HttpSecurityBoundaryTest,73 AuthIntegrationIT.
Temurin21/macOS arm64, PostgreSQL18.6 via Testcontainers, cache Maven isolata.
Nessun DB condiviso o GraphDB; LexO-server invariato.

14 nuove verifiche:

- Vecchi access/setup verificati con RSA precedente durante overlap; setup ancora
  isolato; nuovi token firmati con il nuovo kid e non accettati dal vecchio codec.
- Ritiro della pubblica precedente: vecchi token negati, nuovi ancora validi e JWKS
  con la sola nuova pubblica; nessuna componente privata in entrambe le fasi.
- JWK minima/pubblica normalizzata a RS256/sig, URL certificato importato escluso.
- Startup negato per9 configurazioni: componente privata, RSA2048, kid mancante,
  vuoto, uguale all'attivo o duplicato nella lista, algRS512, use enc, key_ops sign.
- JWT senza firma/alg none e HS256 con materiale pubblico RSA come segreto negati.

Build Docker0.7.0 PASS. Compose `lexo-auth-seventh-test` su loopback18081,
smoke `--retention --rotation --recovery` PASS. Gli overlay RSA/service effettivi
caricano chiavi sintetiche nuove e le precedenti, conservando DB/state key:
JWT emesso prima del riavvio ancora valido, JWT revocato ancora negato, entrambe
le service key ammesse, cursor preesistente e CSRF validi; refresh emette con nuovo
kid. Dopo ritiro: vecchio JWT401, vecchia service key401 INVALID_SERVICE_KEY,
nuovo JWT accettato, cursor/CSRF/logout ancora operativi. Restore/outage/replay
del sesto incremento ripetuti dopo rotazione, insieme a tutti i controlli precedenti.
File temporanei protetti; container/network/volume di prova rimossi dal cleanup.

Il primo tentativo dello smoke ha incontrato una disconnessione durante il riavvio
del proxy senza healthcheck. Aggiunta attesa sulla sola GET pubblica JWKS; nessun
retry di login/refresh/logout. Smoke ripetuto con successo. Permessi dei helper
ordinati prima del cambio ownership, senza richiedere capability FOWNER.
Log: `/private/tmp/lexo-auth-seventh-{verify,build,smoke,cleanup}.log`.
Python/JSON/CI+overlay YAML syntax, Compose config e `git diff --check`: PASS.
Contratto OpenAPI0.7.0 verificato. Nessuna nuova route REST o migrazione.

Limiti: sovrapposizione di una chiave RSA precedente e una service key su singola
istanza reale; la lista configurabile di più pubbliche rimane supportata dal codec.
Nello smoke il ritiro è immediato per testare il rifiuto: non simula l'attesa di
scadenza in produzione. Coordinamento di istanze/verificatori remoti, TLS/ACL,
CI GitHub e altri requisiti residui rimangono NON_RUN. La release v1 è incompleta.

## Evidenze del sesto incremento — 0.6.0

Sesto incremento: `mvn clean verify` **PASS**, 112 test, 0 errori, 0 fallimenti,
0 saltati: 16 CoreSecurityTest,3 DatabaseSettingsTest,3 SecuritySettingsTest,
1 OpenApiContractTest,3 RetentionSettingsTest,6 RequestBodyLimitTest,
7 HttpSecurityBoundaryTest,73 AuthIntegrationIT. PostgreSQL18.6 via Testcontainers,
Temurin21/macOS arm64 e cache Maven isolata; nessun database condiviso/GraphDB.

8 nuove verifiche:

- Default timeout finiti, vincoli/intervalli, zero rifiutato e override JDBC URL
  anche con chiave percent-encoded vietati; parametri TLS ammessi.
- Valori effettivi verificati sul pool Hikari, driver PostgreSQL e JdbcTemplate.
- `pg_sleep(10)` cancellata dal timeout query5s; INSERT precedente nella stessa
  transazione annullato, connessione e autenticazione ancora utilizzabili.
- Errore di apertura transazione, anche incapsulato nel filtro:503 sanificato;
  audit impossibile non trasforma il503 o un401 già emesso; advice MVC503.

Build Docker0.6.0: PASS. Compose `lexo-auth-sixth-test` su loopback18081:
smoke `--retention --recovery` PASS. `pg_dump -Fc`, `pg_restore --single-transaction`
in un nuovo DB, con Auth fermo durante lo snapshot; uguaglianza di conteggi e
checksum dei contenuti di tutte le15 tabelle pubbliche, inclusa Flyway, prima
dello startup. Copie dei secret0600 caricate da un processo Auth ricreato sul DB
ripristinato: JWKS identico, identità/profilo/audit, JWT valido e JWT già revocato
conservati; antenato refresh consumato ancora riconosciuto e replay revoca la
famiglia; nuovo login/logout consistente. Il DB sorgente non viene sovrascritto.

Interruzione reale con stop PostgreSQL: introspection, authorization/check e
auth/me rispondono503 `AUTH_SERVICE_UNAVAILABLE`, readiness DOWN e liveness UP.
Riavvio PostgreSQL: readiness UP, stesso JWT valido e autorizzazione consentita
senza riavviare Auth. Il primo smoke aveva rivelato500 per
`CannotCreateTransactionException`, non derivata da DataAccessException: corretto
nei filtri/advice, aggiunti i test sopra e ripetute suite/build/smoke con successo.

Superati anche i controlli precedenti di bootstrap/setup/CSRF, proxy, body/CORS,
presenza/profilo/audit, retention, riavvio Auth e logout. Container/network/volume
di prova rimossi. Log: `/private/tmp/lexo-auth-sixth-{verify,build,smoke,cleanup}.log`.
Python/JSON/CI YAML syntax, Compose config e `git diff --check`: PASS.
OpenAPI0.6.0 verificato; nessuna nuova API REST/migrazione/segreto.
LexO-server invariato; CI aggiornata ma esecuzione GitHub NON_RUN.

Limiti: dump di fixture non cifrato nel container sacrificabile, copie chiavi in
directory temporanea protetta; cifratura/storage/recovery point/time/promozione
produzione non verificati. Checksum di uguaglianza, non attestazione crittografica
del backup. Nessun kill durante refresh/ingest o guasto di rete con connessioni
bloccate, né test di carico. P08 PASS in ambiente di prova; A31 PASS lato Auth,
integrazione LexO-server NOT_RUN. La release v1 resta incompleta.

## Evidenze del quinto incremento — 0.5.0

Quinto incremento: `mvn clean verify` **PASS**, 104 test, 0 errori, 0 fallimenti,
0 saltati: 16 CoreSecurityTest, 3 SecuritySettingsTest, 1 OpenApiContractTest,
3 RetentionSettingsTest, 6 RequestBodyLimitTest, 4 HttpSecurityBoundaryTest,
71 AuthIntegrationIT. PostgreSQL18.6 tramite Testcontainers, macOS arm64/Temurin21,
cache Maven isolata. Prima esecuzione unit nella sandbox bloccata dall'attach
Mockito; verifica finale con accesso autorizzato ad agente Java e socket Docker.
Nessun database di sviluppo o GraphDB utilizzato; LexO-server invariato.

19 nuove verifiche:

- Soglie body16KiB/32KiB/1MiB/4MiB: limite esatto ammesso, byte aggiuntivo rifiutato;
  Content-Length assente/ingannevole, JSON valido con trailing e reader UTF8;
  stream condiviso senza rewind, skip/bulk read e mutua esclusione stream/reader.
- Body anticipato413 produce un solo REQUEST_REJECTED con requestId correlato,
  nessuna credenziale/IP raw in DB e nessuna modifica a utenti/sessioni.
- Origine/metodo/header CORS non ammessi e origine malformata:403 problem JSON;
  preflight pubblico valido senza JWT/audit di rifiuto; servizi interni preflight
  browser401; richiesta CORS negata non modifica il profilo né invalida il JWT.
- Firewall reale su URL con semicolon:400 JSON sanificato e security event;
  errori MVC attesi400/405/415 mantengono status senza dettagli del payload.
- Fault injection unit: DB indisponibile503 anche quando audit fallisce, eccezione
  filtro500, firewall400, rifiuto401 conservato durante outage audit; messaggi
  di eccezione sensibili esclusi dalle risposte. Queste prove simulano il guasto
  di dipendenza e non sostituiscono un outage fisico di PostgreSQL/rete.

Build Docker multistage0.5.0: PASS. Compose `lexo-auth-fifth-test` su loopback18081:
PASS, PostgreSQL18.6, auth/proxy healthy. Smoke reale: body chunked oltre32KiB
rifiutato dal backend, preflight CORS negato dal backend attraverso il proxy,
esattamente un security event per rifiuto e sessione ancora valida. Superati
anche bootstrap/setup/CSRF, introspection/authorization, presenza/audit, retention
schedulata, riavvio e logout. Risorse Compose di prova rimosse dal cleanup.
Log: `/private/tmp/lexo-auth-fifth-{verify,build,smoke,cleanup}.log`.

Python/JSON/OpenAPI syntax e `git diff --check`: PASS. CI esegue lo smoke esteso,
esecuzione GitHub NON_RUN. Nessuna nuova API REST/migrazione/segreto; contratto
OpenAPI0.5.0 verificato. Test storici H01–H07 e GraphDB restano NOT_RUN.
Rifiuti Tomcat/proxy/rete prima dei filtri non sono audit applicativi verificati;
performance dei buffer/concorrenza massiva e outage fisici restano da verificare.

## Evidenze del quarto incremento — 0.4.0

Quarto incremento: `mvn clean verify` **PASS**, 85 test, 0 errori, 0 fallimenti,
0 saltati: 16 CoreSecurityTest, 3 SecuritySettingsTest, 1 OpenApiContractTest,
3 RetentionSettingsTest, 62 AuthIntegrationIT. Testcontainers PostgreSQL18.6,
Temurin21, cache Maven isolata in `/private/tmp/lexo-auth-m2`.
Il primo tentativo nella sandbox non poteva raggiungere Docker; la verifica finale
è stata eseguita con accesso autorizzato al socket Desktop, DOCKER_HOST esplicito.
Nessun database di sviluppo o GraphDB utilizzato.

Nuove verifiche (15 test):

- Binding dei default e disabilitazione, soglie validate e limite batch.
- Audit scaduti eliminati solo oltre entrambe le date; eventi consegnati tardi,
  audit recenti e identità/sessione attiva preservati; pulizia ripetuta idempotente.
- Catena refresh scaduta mantenuta su sessione viva: replay ancora rilevato e
  revoca dei nuovi JWT; intera catena eliminata su sessione oltre conservazione.
- Identità cancellata logicamente e storico correlato preservati dopo la pulizia;
  refresh eliminato negato, logout idempotente e revoca di sessione assente 404.
- Revoche recenti e token entro le finestre conservati; ledger access/challenge
  non rimossi prima delle 24 ore dopo scadenza; soglie personalizzate rispettate.
- Contatori e blocchi attivi preservati, scope sconosciuti conservati; arretrati
  smaltiti in batch; rollback ripristina tutte le tabelle; sessioni bloccate da
  altre transazioni saltate e due worker serializzati tramite advisory lock DB.

Flyway V1–V4: PASS su schema vuoto e upgrade da V1. V4 aggiunge indici senza
account/segreti predefiniti. Le prove di crash durante il job, performance su
volumi grandi, export/anonimizzazione e backup/restore restano NOT_RUN.
Log verifica: `/private/tmp/lexo-auth-fourth-verify.log`; report JUnit in target.
Nessuna nuova route REST; OpenAPI versione0.4.0, contratti esistenti verificati.
Il selettore storico RDF del nuovo piano è non implementato: H01–H07 NOT_RUN.

Build Docker multistage0.4.0: PASS. Compose reale isolato `lexo-auth-fourth-test`
su loopback18081: PASS, PostgreSQL18.6, auth/proxy healthy. Smoke `--retention`:
PASS, evento sintetico oltre24 mesi eliminato dal job e recente preservato,
riepilogo di commit presente e JWT della sessione attiva ancora valido. Superati
anche bootstrap/setup/CSRF, autorizzazione/proxy, presenza/audit, riavvio e logout.
Container, network e volume di prova rimossi dal cleanup. Log build/smoke/cleanup:
`/private/tmp/lexo-auth-fourth-{build,smoke,cleanup}.log`.
Config Compose validata dal parser Compose; YAML CI, JSON OpenAPI, sintassi Python
e `git diff --check`: PASS. Il parser Ruby generico non accetta la sintassi flow
del Compose preesistente; la validazione di riferimento è `docker compose config`.
CI aggiornata per lo smoke del job, esecuzione GitHub NON_RUN.

## Evidenze del terzo incremento — 0.3.0

Ambiente: macOS arm64, Temurin21.0.12.1, Maven3.10.0, Docker Desktop4.94.0,
Engine29.8.2, Compose5.5.1, PostgreSQL18.6 in container temporanei.
PostgreSQL18 è la versione accettata dall'utente; non è richiesta la verifica17.
Nessun database condiviso né risorsa GraphDB utilizzati; LexO-server invariato.

Verifica: `mvn clean verify` con JAVA_HOME21, Docker Desktop e Testcontainers2.0.5.
Esito: **70 test, 0 errori, 0 fallimenti, 0 saltati**: 16 CoreSecurityTest,
3 SecuritySettingsTest,1 OpenApiContractTest,50 AuthIntegrationIT.
V1–V3 verificate da schema vuoto e in upgrade da V1, senza admin inventati.
Report JUnit: target/surefire-reports e target/failsafe-reports; log target/verification.log.
Controllo OpenAPI ripetuto dopo aggiornamento della documentazione: PASS.

Build Docker multistage: PASS, immagine Java21 e UID10001, filesystem read-only.
Compose isolato lexo-auth-third-test su loopback18081: PASS, PostgreSQL18.6,
backend/proxy healthy. Individuato e corretto il nome del secret RSA nel Compose.
`scripts/smoke-compose.py`: PASS su database nuovo, senza credenziali nei log/argomenti:
startup senza utenti, CLI ripetuta idempotente, setup token limitato, CSRF/login/cambio
password, JWKS pubblico, introspection e autorizzazione live, isolamento proxy,
presenza, patch con versione e audit, riavvio auth con sessione valida, logout con
JWT immediatamente negato. Container/network/volume test rimossi dopo la verifica.
CI configurata per PostgreSQL18 e smoke Compose; esecuzione remota NON_RUN.

## Nuove verifiche0.3.0

- Backoff progressivo1s/2s e blocco900s; credenziali valide non aggirano il blocco;
  contatori invariati dai tentativi respinti e ripristino alla fine finestra.
- Aggregati username e IP impediscono aggiramento mediante rotazione account/IP.
- Due oggetti limiter con lo stesso DB,8 richieste concorrenti e quota5: esattamente
  5 ammesse e3 negate; contatore ancora attivo dopo ricreazione dell'istanza.
- Rate limit password/admin tramite HTTP429+Retry-After, senza mutazioni; quota
  persistente anche se il lavoro fallisce/rollback. Reset solo a scadenza finestra.
- Rate refresh anche per credenziali inesistenti; rotazione sotto limite e nessun
  consumo token quando limitato; replay revoca anche con quota già esaurita.
- Parametri Argon2 configurati verificati, minimo19MiB/2/1 e chiavi mancanti/deboli
  respinte; service key ruotata mantiene HMAC CSRF/cursor/pseudonimi di stato.
- Rifiuti Bearer/CSRF/service key auditati senza credenziali o IP raw; before/after
  profilo preserva null e valori cambiati, con sanitizzazione comune.
- Metriche login/revoche/denial dopo commit; rollback non incrementa revoche,
  idempotenza senza doppio conteggio; gauge live sessioni/online; conteggio di
  introspection valida/negata e assenza label username/URI/IP.

I primi due incrementi avevano32 e56 test passati. Questo aggiunge14 test e una
prova separata del deployment reale; non sostituisce le suite GraphDB/end-to-end.

## Copertura rispetto alla specifica

PASS si riferisce ai casi effettivamente verificati su PostgreSQL18.6, PostgreSQL17 non è più requisito del perimetro accettato.
PARZIALE indica che solo una parte del criterio originale è presente/eseguita.

| Criteri | Stato | Evidenza/limite |
|---|---|---|
| A01,A02 | PASS locale | Schema completo V1–V6, DB assente e prima installazione, upgrade con sessioni esistenti, bootstrap ripetibile e senza HTTP |
| A03,A04,A05 | PASS locale lato Auth | CRUD HTTP dei4 ruoli, quinto ruolo/tipi/campi invalidi negati, unicità case-insensitive anche DELETED, Location/ETag/versioni, delete logica/idempotente e revoche; filtri prima di total/paginazione |
| A06,A07 | PASS locale | VIEWER negato su users; concorrenti disable, mai zero admin; ultimo admin demote negato |
| A08,A09 | PARZIALE | Credenziali generiche, aggregati/backoff, lock concorrenti/istanze, quota persistita; restart reale durante attacco/multi-processo ancora da testare |
| A10,A11,A12,A13 | PASS locale | Setup solo pwd+jwt, me negato, challenge monouso, Unicode/hash/cambio/login |
| A14 | PASS locale | Firma alterata, alg none e HS256 con pubblica RSA come segreto negati; solo RS256 |
| A15 | PASS locale lato Auth | Claim/header errati o mancanti negati su me/introspection/check/filter; TTL eccessivo, UUID invalidi e jku/x5u non fidati coperti |
| A16 | PASS locale | JWT firmato ma jti non nel ledger negato |
| A17 | PASS locale | Scadenza reale TTL60s, access precedente negato, refresh via HTTP con nuovo jti/stesso sid |
| A18,A19 | PASS locale | Due refresh concorrenti, replay revoca committata, logout una sessione conserva l'altra |
| A20 | NOT_RUN | Chiamata post-logout su LexO-server fuori perimetro |
| A21 | PASS locale | Logout-all/password reset/disable HTTP revocano tutte sessioni/access/refresh, incluso access precedente alla rotazione |
| A22 | PASS locale | Tutti i jti non scaduti coperti da paginazione; cursor firmati/tamper e revoca all verificati |
| A23–A30 | PASS locale lato Auth | Matrice4 ruoli/5 operazioni via HTTP, URI esatte senza normalizzazione, grant atomici/idempotenti, ruolo e revoca live con JWT identico, catalogo inattivo, ALL e admin senza grant |
| A31 | PARZIALE | PASS lato Auth: outage PostgreSQL reale503 e recupero senza riavvio Auth; indisponibilità auth/rete e comportamento LexO-server NOT_RUN |
| A32 | PASS locale | Chiave servizio assente e origine browser rifiutate |
| A33 | PASS locale lato Auth | Service key valida con Bearer assente/errato/falsificato/setup negata su introspection/check/filter; JWT registrato valido accettato |
| A34,A36 | PASS locale lato Auth | Tutti i ruoli senza URI, più sessioni aggregate, heartbeat/activity con soglia15s, polling senza scritture, ultimo logout rimuove l'icona |
| A35 | SOSTITUITO dal requisito utente | Dal0.11.0 niente rimozione dopo90s senza heartbeat: IDLE resta visibile fino a scadenza/revoca; fixture e attesa reale31s PASS |
| A37 | PASS locale | Users/global audit/storico altrui negati ai normali, propria history ammessa; privata RSA esclusa da JWKS |
| A38 | PASS locale | Versione obsoleta rifiutata senza lost update |
| A39 | PASS locale lato Auth | Login/refresh/logout: header/cookie/MAC/Fetch Metadata/associazione anonima o sid invalidi negati senza mutazioni; Origin/CORS coperti, Referer fallback valido e logout cookie idempotente |
| A40 | PASS locale | Staging non modifica catalogo; timeout ABORTED persistito senza deattivazioni; completamento atomico/idempotente |
| L24,L25,L27,L28,L29 (lato auth) | PASS locale | Deduplica canonica, conflitto rollback batch, redazione READ ALL, attore DELETED, redazione secret/troncamento64KiB |
| L01–L35 (end-to-end) | NOT_RUN | Nessun LexO-server/GraphDB; outbox e consegna reale non verificati |
| P01–P07 | NOT_RUN | Performance, kill durante refresh/ingest, scanner e guasti di rete residui; smoke riavvio/outage PostgreSQL PASS |
| P08 | PASS locale | Dump/restore nuovo DB con copie RSA e secret; tabelle, login/sessioni, revoche e replay consistenti; produzione non verificata |
| S01–S14 | NOT_RUN | Test LexO-server fuori perimetro di questo intervento |

Verifiche aggiuntive PASS: API/OpenAPI coerenti senza route non implementate pubblicizzate,
limite32KiB del body, API sconosciuta negata, cookie/CSRF e profilo senza hash in risposta.
Ulteriori PASS: revoca sessioni selettiva/all e idempotenza audit; assenza segreti in session view;
ingest concorrente con batch ordinati diversamente senza duplicati/deadlock; precisione decimale
preservata; numeri1 e1.0/ordine chiavi/root set idempotenti; primary LOCK/STATUS_CHANGE validati;
eventi senza indicazione dei campi modificati rifiutati; metriche non incrementate dopo rollback;
history con timestamp uguali senza salti/duplicati e cursor legati ai filtri; contratti HTTP delle
nuove API, chiave servizio obbligatoria, body ingest1MiB e chiavi JSON duplicate rifiutati;
sync concorrente idempotente e mutazioni incrementali dopo start preservate.
LexO-server risultava pulito all'inizio ed è ancora pulito alla verifica finale (`git status --porcelain`).
Non è stata verificata l'integrazione complessiva e non si dichiara DONE secondo §12.5.

## Aggiornamento del piano — 10 ottobre 2026

Aggiunto il requisito di [storico RDF opzionale in SECURED](HISTORY_CONFIGURATION_PLAN.md):
STANDALONE con storico attivo è una configurazione vietata. H01–H07: NOT_RUN,
previsti per la futura implementazione e integrazione LexO-server/GraphDB.
L'aggiornamento del piano modifica solo documentazione: il quarto incremento
implementa la retention Auth, mentre il selettore storico LexO-server resta pianificato.
