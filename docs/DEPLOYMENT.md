# Deploy

Compose include solo LexO-auth, PostgreSQL 18 e proxy locale. PostgreSQL non pubblica porte;
auth è disponibile solo sulla rete backend; il proxy ascolta su loopback e blocca le API interne.
Immagini con tag di linea ricevono patch al rebuild; per produzione pin digest verificati.
Nessuna immagine incorpora chiavi, account o password. Auth esegue con UID 10001,
filesystem read-only e tmpfs /tmp. Provisionare i file segreti con ownership/ACL adeguate.

Per produzione: terminazione TLS gestita, issuer/origin HTTPS, profilo prod, cookie Secure,
DB e rete interna con accesso controllato, TLS diretto o rete privata protetta fra backend,
secret manager persistente. `.env.example` è un esempio: i placeholder non sono valori operativi.
Il Compose fornito è una base di sviluppo, non un deploy produzione verificato.

Variabili: DB_URL, DB_USERNAME, DB_PASSWORD (oppure DB_PASSWORD_FILE nell'immagine),
JWT_PRIVATE_KEY_FILE, JWT_ACTIVE_KID, JWT_ISSUER, JWT_AUDIENCE, LEXO_SERVICE_KEY_FILE, LEXO_STATE_KEY_FILE,
CORS_ALLOWED_ORIGINS, COOKIE_SECURE, RESOURCE_SYNC_TIMEOUT_SECONDS (default3600);
scadenze documentate in .env.example.
Readiness controlla DB; materiale chiavi mancante/errato impedisce già lo startup.
Liveness e readiness non espongono dettagli. Prometheus richiede chiave servizio.
Metriche: auth_login_success_total, auth_login_failure_total, auth_active_sessions,
auth_online_users, auth_introspection_total, auth_authorization_denied_total,
auth_revocation_total, audit_events_ingested_total, audit_events_duplicate_total,
http_server_requests. Le metriche delle mutazioni incrementano solo dopo commit.

Non è fornito un Compose integrato con LexO-server/GraphDB: l'utente ha escluso le
modifiche e l'integrazione del server da questo intervento. Il backend auth non richiede
né contatta LexO-server per avviarsi.

## Incremento0.3.0

PostgreSQL18 è la versione accettata dall'utente e il riferimento di Compose/CI/Testcontainers.
Volume montato su /var/lib/postgresql, come previsto dall'[immagine ufficiale PostgreSQL18](https://hub.docker.com/_/postgres).
Un eventuale volume PG17 esistente richiede una migrazione dump/restore dedicata; non
riusare direttamente la sua directory dati con il nuovo tag. Nessuna migrazione di
volumi esistenti viene eseguita automaticamente.

Nuovo secret obbligatorio state_key: HMAC persistente e distinto dal servizio.
Argon2 e tutti i limiti .env.example sono inoltrati da Compose. Il secret RSA
jwt_private è montato e configurato con lo stesso nome /run/secrets/jwt_private.
La build multistage e il deploy di sviluppo macOS sono verificati con lo smoke
script; questo non certifica TLS/ACL/restore di un ambiente produzione.

Smoke test riproducibile: usare un progetto Compose lexo-auth-*-test o lexo-auth-*-smoke
nuovo, con database vuoto e segreti di prova, quindi eseguire:

```sh
python3 scripts/smoke-compose.py --env-file /percorso/compose.env \
  --project lexo-auth-smoke-test --base-url http://localhost:8081
```

Lo script rifiuta un database che contiene utenti, non cancella dati e usa credenziali
generate in memoria/stdin. Controlla startup, CLI idempotente, setup/login/CSRF, JWKS,
introspection/authorization interne, isolamento proxy, presenza/profilo/audit, riavvio
e logout. La CI include lo stesso smoke su database dedicato e provisioning dei
file0600 all'UID10001; l'esecuzione remota della CI non è ancora avvenuta.

## Incremento0.4.0

Flyway V4 aggiunge indici per la retention su schemi nuovi ed esistenti. Compose
inoltra tutte le variabili RETENTION_* descritte in [OPERATIONS.md](OPERATIONS.md).
Il job è attivo per default: conservazione audit 24 mesi, sicurezza 90 giorni,
access/challenge 24 ore dopo scadenza e sessioni/refresh 30 giorni dopo scadenza
assoluta, con vincoli conservativi sulle catene refresh. La sospensione del job
richiede RETENTION_ENABLED=false e riavvio. Questo flag non seleziona la modalità
SECURED/STANDALONE o la registrazione dello storico nel futuro LexO-server.

Lo smoke con `--retention` inserisce due eventi sintetici sul database sacrificabile,
attende la pulizia del solo evento vecchio, controlla il riepilogo di commit e la
validità della sessione attiva. La CI imposta RETENTION_INTERVAL_MS=1000 per questa
prova; il default di deploy resta60000. La CI remota non è stata eseguita localmente.

## Incremento0.5.0

Lo smoke verifica anche un body chunked oltre32KiB inviato direttamente al backend,
un preflight CORS non consentito via proxy, i rispettivi eventi security e la
validità della sessione attiva dopo i rifiuti. Il proxy conserva il proprio limite
32KiB: rifiuti prodotti direttamente da nginx non attraversano il backend e non
sono quindi inclusi nell'audit PostgreSQL. Nessuna nuova variabile/segreto né
migrazione DB per questo incremento. Le soglie body interne restano quelle delle API.

## Incremento0.6.0

Compose inoltra i cinque limiti DB_* descritti in [OPERATIONS.md](OPERATIONS.md),
con attese finite e configurazione validata. Nessuna nuova migrazione o API REST.
La CI aggiunge `--recovery` allo smoke `--retention` su progetto dedicato: restore
in un nuovo database, copie del materiale chiavi e outage PostgreSQL reale.
Il database sorgente non viene sovrascritto. Lo script arresta/ricrea i servizi
di prova e crea un database aggiuntivo; il cleanup del chiamante rimuove il volume.
Il helper temporaneo di copia chiavi usa UID0 e le sole capability CHOWN/DAC_OVERRIDE
su un mount di prova, per produrre secret0600 leggibili dall'UID10001 anche su Linux.
Il servizio Auth conserva UID10001, cap_drop ALL e filesystem read-only.
Questa verifica locale non certifica storage/cifratura/promozione di produzione;
esecuzione GitHub ancora NON_RUN.

## Incremento0.7.0

Due overlay opzionali e indipendenti completano il deploy della sovrapposizione
chiavi: `deploy/compose.rsa-rotation.yaml` monta JWK pubbliche precedenti read-only;
`deploy/compose.service-rotation.yaml` monta la precedente service key come secret.
Il Compose base non richiede file aggiuntivi. Variabili e procedura in
[OPERATIONS.md](OPERATIONS.md); nessuna chiave di stato o credenziale DB viene
rigenerata dalla rotazione. I file rimangono esterni all'immagine/repository.
Lo smoke `--rotation` esercita entrambi gli overlay reali, rinnovo token e ritiro
delle credenziali precedenti; CI include anche retention e recovery dopo rotazione.
La verifica GitHub e le rotazioni distribuite fra più istanze restano NON_RUN.

## Incremento0.8.0

Le configurazioni DB non ammesse sono respinte prima dell'inizializzazione di
pool, migrazioni e servizi, inclusi gli override del JDBC URL specifici di Hikari.
Il Compose base e gli overlay restano gli stessi. Lo smoke aggiunge due avvii
negativi di processi sacrificabili; i controlli positivi di bootstrap, retention,
rotazione e recovery continuano a essere eseguiti sullo stesso progetto di prova.
La CI usa automaticamente questo smoke esteso; esecuzione remota ancora NON_RUN.

## Incremento0.9.0

Autenticazione live, elenco sessioni, presenza e metriche valutano le scadenze
della sessione con il clock PostgreSQL. Il controllo temporale del JWT usa anche
il clock dell'istanza Java: mantenere gli orologi sincronizzati. Nessuna modifica
allo schema, alle variabili o agli overlay. Build e smoke completo locale PASS;
deploy produzione e CI remota restano NON_RUN.

## Incremento0.12.0 — amministrazione utenti

Nessuna migrazione, nuova chiave o variabile. I client possono usare filtri opzionali
username/role/state su GET /api/v1/users. Username è esatto e case-insensitive;
i filtri si combinano prima di totale e paginazione. Creazione/PATCH condividono
la validazione del profilo. I DTO ora rifiutano campi sconosciuti, enum numerici e
numeri/booleani al posto di stringhe: inviare solo campi e tipi documentati.
Lo smoke Compose/CI aggiunge filtri combinati, rifiuti senza modifica del profilo,
aggiornamento valido e conflitto If-Match su HTTP reale.

## Incremento0.11.0 — presenza globale

Flyway V5 aggiunge last_activity_at alle sessioni. Sulle righe esistenti conserva
il momento del login come ultima attività nota; non forza logout o reset di token.
Compose passa PRESENCE_IDLE_AFTER_SECONDS (default120, intervallo30–86400) e
PRESENCE_ONLINE_WINDOW_SECONDS (default90). La seconda finestra classifica lo stato
IDLE ma non esclude più un utente con una sessione ancora valida.
auth_online_users include gli inattivi; auth_active_sessions mantiene la semantica
precedente. Aggiornare i client per leggere displayName/status e inviare activity
su interazioni reali. [Contratto e guida frontend](PRESENCE_FRONTEND.md).
Non sono necessari endpoint nuovi in LexO-server né associazioni a risorse.

## Incremento0.10.0

La configurazione del deploy rimane quella esistente. Lo smoke aggiunge una
sequenza HTTP reale di grant, cambio ruolo e revoca sul JWT già emesso, e la CI
la esegue automaticamente con gli stessi argomenti. Build0.10.0 e smoke completo
locale PASS; esecuzione GitHub, Server/GraphDB e deploy produzione NON_RUN.

## Incremento0.13.0 — database e installazione

Compose inizializza il solo DB postgres; LexO-auth crea DB_NAME con il login
configurato prima di Flyway. Il volume installation_data conserva il codice
privato tra avvii e comandi CLI. Il proxy espone soltanto le tre risorse statiche
di installazione e le API pubbliche; CSP permette script/CSS/connect dello stesso
host senza contenuti inline. Le API interne/Actuator rimangono escluse.
[Procedura JAR/Compose/frontend e ruoli PostgreSQL](FIRST_INSTALLATION.md).
