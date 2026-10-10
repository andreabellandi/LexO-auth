# Operazioni

Generare chiavi in directory esclusa da Git: `sh scripts/generate-dev-secrets.sh ./secrets`.
Conservare RSA privata e secret in storage persistente; non rigenerare al riavvio.
Flyway esegue V1–V4 automaticamente. Il bootstrap CLI funziona anche senza web server:
`java -jar target/lexo-auth-0.5.0-SNAPSHOT.jar create-admin --username nome.admin`.
Richiede la stessa configurazione del servizio; password letta da console senza eco oppure stdin.
La ripetizione, se esiste già un admin anche disabilitato, non crea un altro account.

Rotazione RSA: esportare JWK pubblica precedente dal JWKS, salvarla fuori dal repo, assegnare
un nuovo kid e private PEM, impostare JWT_PREVIOUS_PUBLIC_KEY_FILES, riavviare. Tenere
la vecchia pubblica almeno fino alla scadenza massima degli access token e challenge emessi
con essa più 30s. Più istanze devono pubblicare la medesima allowlist.
Rotazione servizio: impostare LEXO_PREVIOUS_SERVICE_KEY_FILE nel JAR, nuovo file attivo,
aggiornare chiamanti e poi rimuovere il precedente. Compose non configura ancora la finestra doppia.

Backup: esportare con `pg_dump` usando credenziali da file/secret store; cifrare il dump e
salvare separatamente il materiale chiavi. Ripristinare in un DB isolato con `pg_restore`,
verificare login e introspezione con le stesse chiavi prima di promuoverlo. Restore non ancora testato.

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
