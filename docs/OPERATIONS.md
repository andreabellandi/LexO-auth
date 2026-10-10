# Operazioni

Generare chiavi in directory esclusa da Git: `sh scripts/generate-dev-secrets.sh ./secrets`.
Conservare RSA privata e secret in storage persistente; non rigenerare al riavvio.
Il preflight crea il DB locale mancante se autorizzato; Flyway esegue V1–V6 automaticamente.
[Prima installazione, credenziali DB e codice temporaneo](FIRST_INSTALLATION.md). Il bootstrap CLI funziona anche senza web server:
`java -jar target/lexo-auth-0.14.0-SNAPSHOT.jar create-admin --username nome.admin`.
Richiede la stessa configurazione del servizio; password letta da console senza eco oppure stdin.
La ripetizione, se esiste già un admin anche disabilitato, non crea un altro account.

Rotazione RSA: esportare JWK pubblica precedente dal JWKS, salvarla fuori dal repo, assegnare
un nuovo kid e private PEM, impostare JWT_PREVIOUS_PUBLIC_KEY_FILES, riavviare. Tenere
la vecchia pubblica almeno fino alla scadenza massima degli access token e challenge emessi
con essa più 30s. Più istanze devono pubblicare la medesima allowlist.
Rotazione servizio: impostare LEXO_PREVIOUS_SERVICE_KEY_FILE nel JAR, nuovo file attivo,
aggiornare chiamanti e poi rimuovere il precedente. Gli overlay Compose descritti
sotto consentono entrambe le rotazioni in modo indipendente.

Backup: esportare con `pg_dump` usando credenziali da file/secret store; cifrare il dump e
salvare separatamente il materiale chiavi. Ripristinare in un DB isolato con `pg_restore`,
verificare login, introspezione e revoche con le stesse chiavi prima di promuoverlo.
Conservare anche service key, state key, issuer, audience, kid attivo e pubbliche
precedenti: il solo dump non ricostruisce questa configurazione. Un restore conserva
lo stato al momento dello snapshot; le revoche successive richiedono il recupero
dei dati più recenti o una revoca delle sessioni ripristinate prima della riapertura.
La prova locale con `--recovery` verifica un dump di fixture e chiavi di test;
cifratura, storage esterno, recovery point/time e promozione di produzione restano
da verificare. Il dump di prova rimane nel container PostgreSQL sacrificabile.

401: token/type/ledger/sessione o credenziale servizio non valida. 403: ruolo, CSRF, origin
o route negata. 409: ultimo admin/versione/username. 503: DB non verificabile; nessun fallback.
Consultare requestId e readiness. Evitare log di password/JWT e dump dei request body.
I dati di test esterni configurati con TEST_DB_URL vengono TRONCATI: usare esclusivamente
database dedicati sacrificabili. Non usare mai DB condivisi, sviluppo o produzione.

Sync catalogo: POST sync/start con un UUID nuovo, inviare tutte le risorse tramite batch,
poi POST sync/complete. Lo staging non modifica il catalogo prima della finalizzazione.
Ritentare complete è sicuro. RESOURCE_SYNC_IN_PROGRESS: un altro run OPEN è presente;
RESOURCE_SYNC_ABORTED: timeout superato, ripetere l'enumerazione con un nuovo syncId;
RESOURCE_SYNC_CONFLICT: stesso URI nello staging con contenuto diverso, correggere il produttore.
La scadenza è controllata prima delle chiamate sync e da un job ogni60s (non altera root).

Audit: batch<=100 eventi e1MiB; 200 indica persistenza confermata, duplicates è un successo
idempotente. AUDIT_EVENT_CONFLICT indica riuso di un eventId per un payload divergente;
non rigenerare casualmente l'ID per nascondere il problema. Consultare /audit/events come
admin e /me/history per il proprio storico. Il dettaglio segue READ live, mai grant storici.
Ordinamento DESC timestamp+eventId; nextCursor è firmato e legato ai filtri. La rotazione del segreto servizio non invalida CSRF/cursor o pseudonimi: usa una chiave distinta.

Fingerprint canonico: oggetti con chiavi ordinate, numeri BigDecimal normalizzati,
ownerUris ordinati come insieme, altri array con ordine originale, UUID/Instant nel formato
normalizzato del DTO, campi opzionali assenti/null equivalenti. È una convenzione applicativa,
non una rivendicazione di conformità RFC8785. L'hash riguarda il payload originale normalizzato;
solo il contenuto sanificato viene memorizzato nei campi changes/details.

Revoche: GET /users/{id}/sessions offre metadati paginati; POST /sessions/revoke accetta
sessionId oppure all=true, più reason simbolica. I token opachi accidentalmente forniti
come reason sono oscurati anche nel DB sessioni. Ripetere la revoca non duplica l'audit.
GET interno /tokens/revoked usa since opzionale, limit1–1000 e nextCursor; l'ordine è
(revoked_at,jti) ASC. È diagnostica, non sostituisce l'introspezione live.

## Chiave di stato e password

LEXO_STATE_KEY_FILE è un nuovo segreto obbligatorio in0.3.0: almeno32 byte casuali in
Base64 standard, distinto da service key attiva/precedente. Conservarlo e condividerlo
fra tutte le istanze; Compose lo monta come /run/secrets/state_key. Una migrazione da
0.2 richiede di provisionarlo e comporta una sola transizione dei pseudonimi login,
con nuovi contatori, CSRF e cursor: gli access JWT e refresh non cambiano. Non ruotarlo
insieme alla service key. Ruotarlo deliberatamente invalida CSRF/cursor e cambia
namespace dei limiti: predisporre una migrazione coordinata; nessun reset automatico.

ARGON_MEMORY_KIB (19456..262144), ARGON_ITERATIONS (2..10), ARGON_PARALLELISM (1..8)
controllano i nuovi hash. I vecchi hash rimangono verificabili perché contengono il
costo usato. Prima di alzare i costi misurare latenza/RAM nel proprio ambiente.
Un benchmark sistematico con carico concorrente resta da eseguire.

I limiti .env.example sono persistenti e operano anche fra istanze. I lock acquisiscono
le chiavi in ordine per evitare inversioni. Le quote HTTP sono committate prima delle
mutazioni; il loro rollback non restituisce quota. Non eliminare contatori attivi per
sbloccare involontariamente abuso. La retention elimina solo contatori oltre la finestra e il periodo di conservazione
configurato, mantenendo i blocchi ancora attivi.

## Retention — incremento 0.4.0

Il job parte dopo il primo intervallo, poi attende lo stesso intervallo dopo ogni
esecuzione. È attivo per default; configurazione acquisita all'avvio del processo:

| Variabile | Default | Significato e intervallo ammesso |
|---|---|---|
| RETENTION_ENABLED | true | Abilita la pulizia; false sospende tutte le eliminazioni |
| RETENTION_AUDIT_MONTHS | 24 | Mesi di calendario, 1–1200 |
| RETENTION_SECURITY_DAYS | 90 | Giorni per eventi di sicurezza, 1–36500 |
| RETENTION_ACCESS_HOURS | 24 | Ore dopo scadenza access/challenge, 24–87600 |
| RETENTION_SESSION_DAYS | 30 | Giorni dopo scadenza assoluta sessione e dei suoi refresh, 1–36500 |
| RETENTION_COUNTER_HOURS | 24 | Ore aggiuntive oltre fine finestra/blocco, 1–87600 |
| RETENTION_BATCH_SIZE | 1000 | Righe per tabella/scope, o sessioni per ciclo, 1–10000 |
| RETENTION_INTERVAL_MS | 60000 | Intervallo in millisecondi, 1000–86400000 |

Le proprietà corrispondenti sono `lexo.retention.enabled`, `audit-months`,
`security-days`, `access-hours`, `session-days`, `counter-hours`, `batch-size`,
`interval-ms`. Valori fuori intervallo impediscono l'avvio. Le variabili sono
inoltrate anche da Compose. Il flag è distinto da `lexo.history.enabled`, pianificato
per il futuro LexO-server: sospendere la pulizia non sospende la registrazione audit.

Audit applicativi eliminabili solo quando **sia occurred_at sia received_at**
superano il periodo: un evento consegnato tardi rimane conservato per almeno
24 mesi dalla ricezione con il default. Security events usano occurred_at.
I batch successivi smaltiscono gli arretrati, senza cancellare utenti, catalogo,
grant o sync; gli identificativi degli utenti cancellati logicamente restano.
La deduplica ingest si basa sugli eventi conservati: dopo retention non garantisce
il riconoscimento di un eventId eliminato. Non riprodurre arbitrariamente vecchi
batch già confermati oltre il periodo di conservazione.

Gli access token e i challenge rimangono almeno 24 ore dopo la scadenza, anche se
usati/revocati. Una sessione viene eliminata solo oltre il periodo dalla scadenza
assoluta e quando tutti i suoi refresh e access token hanno superato i rispettivi
periodi. Le catene refresh vengono eliminate insieme alla sessione: token già
consumati restano riconoscibili anche se scaduti mentre la sessione è ancora usabile.
La retention delle sessioni è conservativa: la sola revoca o scadenza idle non
anticipa la soglia basata sulla scadenza assoluta. Il batch limita il numero di
sessioni, non il numero dei relativi token figli, eliminati atomicamente.

I contatori login sono eliminabili solo oltre finestra e blocco più il periodo
aggiuntivo; quelli request solo oltre la finestra dello scope più il periodo.
Scope sconosciuti vengono conservati. Le righe già bloccate da altre transazioni
sono saltate; un advisory lock transazionale consente un solo job per database.
Ogni ciclo è atomico, con timeout transazionale di 30 secondi: un fallimento
annulla tutte le eliminazioni. Dopo un commit con eliminazioni il log
`Retention committed` riporta solo conteggi per tabella, senza identità o payload.
Monitorare errori del job e crescita tabelle per adeguare batch/intervallo;
nessuna nuova API REST consente di cancellare audit.

Su installazioni esistenti V4 aggiunge indici e il job applica i default anche
agli arretrati. Per sospendere la pulizia prima di un upgrade impostare
`RETENTION_ENABLED=false`; predisporre backup e la policy di conservazione prima
di riattivarla. La retention non esegue export né anonimizzazione.

## Attese database — incremento 0.6.0

I default limitano attesa del pool, connessione, lettura socket e singola query JDBC:

| Variabile | Default | Intervallo ammesso e unità |
|---|---|---|
| DB_POOL_TIMEOUT_MS | 3000 | 500–60000 millisecondi |
| DB_VALIDATION_TIMEOUT_MS | 1000 | 250–10000 millisecondi, inferiore al pool |
| DB_CONNECT_TIMEOUT_SECONDS | 3 | 1–60 secondi |
| DB_SOCKET_TIMEOUT_SECONDS | 10 | 2–300 secondi |
| DB_QUERY_TIMEOUT_SECONDS | 5 | 1–120 secondi, inferiore al socket |

Sono inoltrate da Compose e mappate alle proprietà `lexo.database.*`.
Valori zero/fuori intervallo o relazioni non valide impediscono l'avvio.
`connectTimeout` e `socketTimeout` nella query string di DB_URL sono rifiutati:
usare le variabili sopra, evitando override dei valori validati. Sono ammessi
gli altri parametri JDBC, ad esempio `sslmode=verify-full`.
Il timeout query applica la cancellazione PostgreSQL: una transazione fallita
esegue rollback. Il job retention mantiene anche il proprio timeout transazionale.
Questi limiti riguardano le singole attese, non una durata massima totale della
richiesta: una richiesta può eseguire più query e tentare anche l'audit del rifiuto.
Con DB indisponibile le API protette restituiscono un problem sanificato503;
readiness è DOWN, liveness rimane UP. Il pool si riconnette dopo il recupero del DB.

Lo smoke `--recovery`, esclusivamente su progetto sacrificabile con schema iniziale
senza utenti, ferma Auth per uno snapshot stabile, confronta tutte le tabelle
pubbliche del dump ripristinato in un nuovo database e riavvia Auth con copie del
materiale chiavi. Controlla JWT/sessione valida, revoca precedente, JWKS, identità,
audit, replay refresh e nuovo login/logout. Arresta poi PostgreSQL, verifica503 e
le probe, riavvia PostgreSQL e controlla recupero senza riavviare Auth.
Il chiamante deve sempre eseguire `docker compose down --volumes` sul progetto di
prova: elimina anche il database ripristinato e il dump temporaneo.

## Rotazione Compose — incremento 0.7.0

La configurazione viene caricata all'avvio; ruotare il materiale tramite secret
manager e ricreare Auth. Conservare DB, issuer, audience e state key durante la
rotazione: la service key non deve diventare la chiave HMAC di CSRF/cursor/limiti.
Usare un nuovo kid per la nuova privata RSA; esportare prima la sola JWK pubblica
del kid precedente dal JWKS. Ogni istanza deve ricevere la stessa allowlist.

Per RSA, impostare nell'env file due variabili:

```dotenv
JWT_PREVIOUS_PUBLIC_KEYS_DIR=/percorso/assoluto/jwks-pubbliche
JWT_PREVIOUS_PUBLIC_KEY_FILES=/run/lexo/previous-jwks/precedente.json
```

La directory host deve esistere e contenere solo JWK JSON pubbliche leggibili dal
container. Per più chiavi, usare una lista di percorsi container separati da virgola.
`deploy/compose.rsa-rotation.yaml` monta la directory read-only; non la crea se manca.
Aggiornare JWT_ACTIVE_KID e la privata corrente nel secret store; mantenere le
precedenti pubbliche per almeno `max(JWT_ACCESS_TTL_SECONDS,300)+30` secondi dopo
l'ultima emissione con la vecchia privata, e fino all'aggiornamento dei verificatori.

```sh
docker compose --env-file .env -f compose.yaml -f deploy/compose.rsa-rotation.yaml \
  up --no-deps --force-recreate -d --wait --wait-timeout 60 lexo-auth
docker compose --env-file .env -f compose.yaml -f deploy/compose.rsa-rotation.yaml restart proxy
```

Per la chiave servizio, impostare LEXO_PREVIOUS_SERVICE_KEY_FILE al **file host**
contenente la vecchia chiave Base64, leggibile da UID10001, e provisionare la nuova
chiave attiva. Usare `-f deploy/compose.service-rotation.yaml`, al posto dell'overlay
RSA oppure insieme. L'overlay monta il file come secret e configura nell'app
`/run/secrets/previous_service_key`. Nel JAR la stessa variabile indica invece il
percorso direttamente accessibile al processo. Aggiornare tutti i chiamanti durante
la sovrapposizione; l'app accetta entrambe le chiavi e mantiene sessioni/HMAC.
Il proxy viene riavviato per aggiornare la risoluzione del container ricreato.

Alla fine della sovrapposizione, ricreare Auth senza l'overlay corrispondente,
con env e secret attivi aggiornati; poi riavviare il proxy. Le chiavi ritirate non
sono più accettate; rimuovere una pubblica RSA prima della scadenza rende subito
inutilizzabili gli access JWT firmati con essa. I refresh restano credenziali opache
nel DB e possono emettere token con la nuova chiave.

Le JWK precedenti richiedono kid non vuoto/univoco, RSA>=3072, nessuna componente
privata. Metadati omessi sono normalizzati; se presenti, alg deve essere RS256,
use sig e key_ops solo verify. Certificati/URL extra non sono pubblicati nel JWKS.
Configurazioni incompatibili impediscono l'avvio. Lo smoke `--rotation` verifica
sovrapposizione e ritiro con chiavi sintetiche sul progetto sacrificabile; ritira
subito quelle precedenti per provarne il rifiuto, senza attendere la scadenza.

## Validazione anticipata — incremento 0.8.0

La validazione DB viene eseguita prima della creazione dei bean ordinari, quindi
prima di pool JDBC, Flyway e servizi. Verifica gli intervalli/relazioni di
`lexo.database.*` e rifiuta connectTimeout/socketTimeout sia in spring.datasource.url
(DB_URL) sia nell'eventuale spring.datasource.hikari.jdbc-url. Anche i nomi di
parametro percent-encoded vengono riconosciuti. La configurazione deve quindi
essere valida già prima del primo tentativo di connessione; TLS via sslmode resta
ammesso. Non sono introdotte nuove variabili, migrazioni o API REST.

Lo smoke avvia due processi temporanei con URL non ammessi verso un host inesistente:
entrambi devono terminare con il messaggio fisso di preflight, senza avvio di
Hikari/Flyway. I log completi vengono analizzati in memoria e non stampati.
La suite di integrazione aggiunge un contesto PostgreSQL separato con access TTL60s
per verificare la scadenza effettiva e il rinnovo via HTTP; `mvn verify` richiede
circa un minuto aggiuntivo per questa prova, senza manipolare clock o ledger.

## Sessioni e presenza — incrementi 0.9.0 e 0.11.0

L'autenticazione live confronta le scadenze assoluta/idle della sessione con
`now()` PostgreSQL, nella stessa query che verifica il ledger dell'access token.
Come in elenco sessioni, presenza e metriche, il termine deve essere strettamente
successivo al tempo DB: una sessione già scaduta non viene riattivata da heartbeat
o refresh. La validazione temporale della firma JWT conserva il proprio controllo
Java e lo skew configurato dal codice; la decisione richiede anche il ledger live.
Sincronizzare gli orologi di database e istanze resta necessario per il deploy.

Il refresh rinnova solo il termine idle, limita la nuova credenziale al termine
assoluto della sessione e non aggiorna `last_seen_at`. L'heartbeat aggiorna solo
`last_seen_at` della sessione autenticata, con intervallo minimo15s; il polling
degli online non lo aggiorna. Login multipli contano come un unico utente online.
Dal0.11.0 activity aggiorna last_activity_at e last_seen_at della propria sessione;
gli utenti inattivi restano elencati con stato IDLE. ACTIVE richiede connessione
e attività recenti nella stessa sessione. Configurare PRESENCE_IDLE_AFTER_SECONDS
(default120, min30, max86400) e PRESENCE_ONLINE_WINDOW_SECONDS (default90).
Entrambe le variabili sono inoltrate da Compose. Il gauge auth_online_users ora
include gli inattivi con sessione valida. Flyway V5 inizializza l'attività delle
sessioni esistenti al login originale (created_at), senza interpretare heartbeat
passati come interazioni umane. Non richiede nuove chiavi né modifiche a LexO-server.
La suite verifica finestre e scadenze lunghe tramite timestamp di fixture
PostgreSQL controllati e attende realmente31s per la soglia idle configurata a30s;
non attende12 ore/7 giorni e non simula il frontend.
Per la scadenza effettiva del JWT resta il test con TTL60s del precedente incremento.

[Guida per polling, heartbeat, attività e icone](PRESENCE_FRONTEND.md).
Le API di presenza non prolungano la durata della sessione; mantenere il normale
flusso refresh del frontend. Un client chiuso diventa IDLE fino a scadenza o revoca.

## Verifiche dei confini di autorizzazione — incremento 0.10.0

La suite aggiunge envelope JWT di prova firmati dalla RSA del test ma con claim
errati/mancanti, TTL eccessivo, identificatori non validi o jti fuori ledger;
header jku/x5u non fidati sono respinti. Gli stessi envelope devono essere negati
da me, introspection, authorization/check e filter, anche con service key valida.
Bearer assente, schema errato, envelope malformato, firma alterata o setup token
non danno accesso alle tre API interne che richiedono anche l'identità utente.

La matrice HTTP confronta i quattro ruoli con READ/WRITE/LOCK/ROOT_MANAGE/ADMIN_ONLY,
su root assegnate e non assegnate. URI diverse per prefisso, suffisso, fragment,
maiuscole, percent-encoding, protocollo o slash finale rimangono distinte.
Grant non valido è atomico; ripetizione non aggiunge eventi/versioni; cambio ruolo
e revoca hanno effetto con lo stesso JWT, senza rinnovo o nuovo login.

Si tratta di un incremento di verifica: nessuna modifica al codice Java di
produzione, alla configurazione di deploy o allo schema. Test HTTP eseguiti con
MockMvc e PostgreSQL reale. Lo smoke Compose aggiunge un utente EDITOR temporaneo,
grant idempotenti, WRITE su due root, downgrade a VIEWER e revoca di una root,
confrontando check/filter/introspection con lo stesso JWT. Usa richieste HTTP
reali e conserva i cookie originali dell'admin per le altre prove dello smoke.
Il traffico Server/GraphDB e il browser restano esclusi.
