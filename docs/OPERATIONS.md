# Operazioni

Generare chiavi in directory esclusa da Git: `sh scripts/generate-dev-secrets.sh ./secrets`.
Conservare RSA privata e secret in storage persistente; non rigenerare al riavvio.
Flyway esegue V1 automaticamente. Il bootstrap CLI funziona anche senza web server:
`java -jar target/lexo-auth-0.1.0-SNAPSHOT.jar create-admin --username nome.admin`.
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
