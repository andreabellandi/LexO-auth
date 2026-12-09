# API dell'incremento 0.14.0

Base `/api/v1`, Bearer per endpoint protetti, no-store, errori problem+json con code/requestId.
OpenAPI 3.1 statica in `openapi.json` comprende solo gli endpoint effettivamente presenti.

Flusso browser/CLI HTTP: GET /auth/csrf conserva cookie XSRF-TOKEN; POST /auth/login
con Origin consentito, cookie e X-CSRF-Token. Primo login ritorna passwordChangeToken;
POST /auth/change-password con quel Bearer e newPassword; rifare GET csrf e login ordinario.
La risposta ordinaria contiene accessToken, user, expiresIn, csrfToken e imposta refresh HttpOnly.
Refresh con cookie e CSRF associato alla sessione; GET csrf può rinnovarlo.
Access token solo in memoria. Ogni logout invalida cookie e token della sessione.

Esempio CSRF/login, con BASE_URL, FRONTEND_ORIGIN e file JSON credenziali da storage sicuro:

```sh
curl --fail --silent -c /tmp/lexo-cookies "$BASE_URL/api/v1/auth/csrf" > /tmp/lexo-csrf.json
CSRF_TOKEN=$(jq -r .csrfToken /tmp/lexo-csrf.json)
curl --fail --silent -b /tmp/lexo-cookies -c /tmp/lexo-cookies \
  -H "Origin: $FRONTEND_ORIGIN" -H "X-CSRF-Token: $CSRF_TOKEN" \
  -H 'Content-Type: application/json' --data-binary "@$LOGIN_JSON_FILE" \
  "$BASE_URL/api/v1/auth/login"
```

Usare file temporanei 0600 e distruggerli dopo l'uso; non salvare la risposta JWT in log condivisi.
POST /users richiede initialPassword, username, role; resourceUris opzionale.
GET utenti e catalogo: page 0-based, size default20 max100, page max1000000.
GET /users è amministrativo e accetta username esatto case-insensitive, role
(uno dei quattro ruoli) e state (ACTIVE/DISABLED/DELETED): filtri opzionali combinati
con AND prima di total e paginazione; nessun wildcard o match parziale. Default
senza filtri conserva tutti gli utenti, anche DELETED. Profilo, URI, count e pagina
sono letti in uno snapshot DB coerente; ordine username/id. Esempio:
`GET /users?role=VIEWER&state=ACTIVE&page=0&size=20`.
PATCH utenti presence-aware,
campi ammessi username/displayName/email/role/state; If-Match obbligatorio `"version"`;
null consentito per displayName/email. DELETE logica, non autocancellazione admin.
Creazione e PATCH condividono la validazione del profilo: displayName non vuoto
né solo spazi e max120; email non vuota, @Email e max254. Email non è credenziale
di login e non richiede un dominio pubblico. PATCH valida solo i campi forniti:
un valore legacy non conforme non impedisce cambi di ruolo/stato o la correzione
del profilo. DTO con campi sconosciuti o enum
numerici sono respinti400; numeri/booleani non vengono convertiti in stringhe.
I campi applicativi delle mappe audit mantengono i loro tipi e numeri esatti.
Location/ETag sono restituiti alla creazione; GET dettaglio e PATCH restituiscono
ETag della versione corrente. If-Match mancante/malformato è400, obsoleto409
USER_VERSION_CONFLICT. Dopo delete, l'admin può ancora leggere il profilo DELETED,
ma PATCH non lo riattiva; DELETE ripetuta204 senza un secondo evento.
POST /users/{id}/resources e /resources/removals: body {"uris":[...]}, max100, idempotenti.
POST /users/{id}/password-reset: temporaryPassword, revoca tutte le sessioni.
GET /users/{id}/resources consentito al proprietario o admin. /auth/me restituisce profilo live.
Presenza globale per tutti i ruoli, indipendente dai grant URI: GET /presence/online
restituisce asOf/count/users, ogni persona con userId/username/displayName/status.
ACTIVE indica una sessione con heartbeat e attività recenti; IDLE rimane visibile
finché esiste una sessione valida. POST /presence/heartbeat ogni30s aggiorna solo
la connessione; il nuovo POST /presence/activity segnala interazioni umane.
Entrambi senza body, risposta204, scritture accorpate ogni15s; polling/heartbeat/
activity non estendono la sessione. Inattività default120s configurabile; heartbeat
default90s. Logout dell'ultima sessione elimina l'utente dal prossimo snapshot.
[Guida frontend, contratto e compatibilità](PRESENCE_FRONTEND.md).

Limiti body: pubblico32KiB, authorization/check16KiB, audit ingest1MiB, catalogo/sync-batch
e authorization/filter4MiB. Valgono anche per trasferimenti senza Content-Length.
Dal quinto incremento il body completo viene verificato prima di parsing e mutazioni,
inclusi bytes successivi a un JSON valido: superamento =413 REQUEST_TOO_LARGE.
I preflight CORS pubblici consentiti non richiedono JWT; origine/metodo/header non
ammessi =403 ORIGIN_FORBIDDEN. Per servizi interni e Prometheus, Origin o Fetch
Metadata del browser sono rifiutati anche sui preflight:401 INVALID_SERVICE_KEY.
Questi rifiuti hanno lo stesso formato problem+json e requestId delle altre API.
URL rifiutati dal firewall:400 INVALID_REQUEST, senza dettagli del percorso;
guasti applicativi inattesi:500 INTERNAL_ERROR; DB non verificabile:503 AUTH_SERVICE_UNAVAILABLE.

Servizi aggiunti:

| Metodo | Percorso | Uso |
|---|---|---|
| POST | /presence/activity | Tutti i ruoli, segnala attività nella propria sessione |
| GET | /users/{id}/sessions | Admin, lista paginata dei metadati sessione |
| POST | /users/{id}/sessions/revoke | Admin, sessionId oppure all=true e reason |
| GET | /users/{id}/history | Proprio storico o admin |
| GET | /me/history | Shortcut dello storico personale |
| GET | /audit/events | Admin, storico globale |
| GET | /internal/tokens/revoked | Service key, lista jti revocati |
| POST | /internal/resources/sync/start | Service key, apre staging persistente |
| POST | /internal/resources/sync/batch | Service key, batch<=1000 root |
| POST | /internal/resources/sync/complete | Service key, finalizza snapshot completo |
| POST | /internal/audit-events | Service key, batch audit<=100 eventi |

History: filtri from/to/eventType/resourceUri; userId aggiuntivo per /audit/events.
limit default50/max100 e cursor restituito in nextCursor. Un utente ordinario non può
interrogare storico altrui. Dopo una revoca READ restano i metadati ma changes/details
sono omessi. Eventi amministrativi senza owner RDF mostrano ai normali solo metadati.
Lista revoked: since RFC3339, limit default100/max1000 e cursor; omette JWT scaduti.

Sync: body start/complete {"syncId":"UUID"}, batch {"syncId":"UUID","resources":[...]}.
Il catalogo e lo staging accettano i tipi `LEXICON`, `DICTIONARY`, `TEXT`,
`CORPUS` e `WORDNET`. Assegnazioni e autorizzazione usano l'IRI esatta
indipendentemente dal tipo.
Complete è idempotente; un run ABORTED non può essere riaperto. Timeout default3600s.
La finalizzazione conserva le mutazioni incrementali avvenute dopo start.

Ingest: body {"events":[...]}, risposta accepted/duplicates/rejected/requestId. Il batch
è tutto-o-niente. UUID/timestamp/IRI obbligatori; source esclusivamente LEXO_SERVER,
eventType CREATE/UPDATE/DELETE/LOCK/UNLOCK/STATUS_CHANGE. LOCK e UNLOCK devono descrivere
rispettivamente completed→revised e revised→completed; STATUS_CHANGE solo working↔completed.
changes è obbligatorio e deve identificare almeno un predicato oppure un campo before/after.
L'attore può ora essere cancellato
logicamente e la sessione scaduta: la consegna ritardata resta valida.

## Throttling

HTTP429 RATE_LIMITED include Retry-After in secondi; non ritentare prima della scadenza.
Login: 5 fallimenti per username+IP in900s bloccano900s. Dal terzo fallimento backoff1s,
poi2s (configurabile); username e IP hanno anche contatori indipendenti, rispettivamente
20 e100 fallimenti, per contrastare la rotazione di IP o account. Un successo pulisce
solo i contatori username/pair, non l'abuso IP verso altri account.
Refresh: 30 richieste/60s per sessione e IP; password: 5/900s per utente e IP;
amministrazione: 120/60s per amministratore e IP su /users, /users/** e /audit/events.
Ogni limite è configurabile. Counter persistenti con lock PostgreSQL, senza cache locale.
I tentativi di cambio password e amministrazione consumano quota anche quando la
validazione o la transazione fallisce. Un refresh riutilizzato revoca comunque la
famiglia prima del controllo quota. IP = indirizzo peer, nessuna fiducia in X-Forwarded-For.
Dietro il proxy più client possono condividere il limite IP; dimensionarlo per il deploy.

Il terzo incremento non aggiunge route REST: completa il comportamento di quelle esistenti.

## Prima installazione

GET /auth/installation/status è pubblico e indica installationRequired.
POST /auth/installation/administrator crea una sola volta il primo ADMINISTRATOR
con username/password, codice locale nell’header X-LexO-Installation-Token e
CSRF anonimo con Origin/cookie/header. Restituisce201 User/Location/ETag, senza
sessione/JWT, e chiude permanentemente la procedura. Pagina `/install.html`.
[Configurazione, flusso frontend, scadenza e rinnovo](FIRST_INSTALLATION.md).
