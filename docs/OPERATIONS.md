# Operazioni

Generare chiavi in directory esclusa da Git: `sh scripts/generate-dev-secrets.sh ./secrets`.
Conservare RSA privata e secret in storage persistente; non rigenerare al riavvio.
Flyway esegue V1 automaticamente. Il bootstrap CLI funziona anche senza web server:
`java -jar target/lexo-auth-0.2.0-SNAPSHOT.jar create-admin --username nome.admin`.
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
Ordinamento DESC timestamp+eventId; nextCursor è firmato e legato ai filtri. Durante una
rotazione del segreto servizio i cursor precedenti diventano invalidi: ricominciare la lista.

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
