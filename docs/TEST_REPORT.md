# Rapporto verifiche — 10 ottobre 2026, incremento0.3.0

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
| A01,A02 | PASS locale | Schema completo V1–V3, upgrade, bootstrap ripetibile e senza HTTP |
| A03,A04,A05 | PARZIALE | Quattro ruoli, username case-insensitive/deleted, delete logica; matrice API completa da estendere |
| A06,A07 | PASS locale | VIEWER negato su users; concorrenti disable, mai zero admin; ultimo admin demote negato |
| A08,A09 | PARZIALE | Credenziali generiche, aggregati/backoff, lock concorrenti/istanze, quota persistita; restart reale durante attacco/multi-processo ancora da testare |
| A10,A11,A12,A13 | PASS locale | Setup solo pwd+jwt, me negato, challenge monouso, Unicode/hash/cambio/login |
| A14,A15 | PARZIALE | Firma alterata, algoritmoRS512, claim/header12 casi; none/HS256 da aggiungere |
| A16 | PASS locale | JWT firmato ma jti non nel ledger negato |
| A17 | NOT_RUN | Scadenza access reale + refresh da aggiungere |
| A18,A19 | PASS locale | Due refresh concorrenti, replay revoca committata, logout una sessione conserva l'altra |
| A20 | NOT_RUN | Chiamata post-logout su LexO-server fuori perimetro |
| A21 | PARZIALE | Password reset revoca tutte; logout-all/disable HTTP da estendere |
| A22 | PASS locale | Tutti i jti non scaduti coperti da paginazione; cursor firmati/tamper e revoca all verificati |
| A23–A30 | PARZIALE | URI esatte/fragment, grant atomici/idempotenti, revoca e cambio ruolo live, catalogo inattivo, ALL, admin globale; estendere matrice completa |
| A31 | NOT_RUN | Policy503 implementata; outage DB/restart non testati |
| A32 | PASS locale | Chiave servizio assente e origine browser rifiutate |
| A33 | PARZIALE | Chiave e JWT validi accettati; Bearer assente negato su check; JWT falsificato unit; estendere matrice HTTP |
| A34,A35,A36 | PARZIALE | Online globale anche VIEWER senza URI e revoca; sequenza completa heartbeat/finestra da estendere |
| A37 | PASS locale | Users/global audit/storico altrui negati ai normali, propria history ammessa; privata RSA esclusa da JWKS |
| A38 | PASS locale | Versione obsoleta rifiutata senza lost update |
| A39 | PARZIALE | CSRF mancante negato, firmato valido accettato; matrice cross-site completa da aggiungere |
| A40 | PASS locale | Staging non modifica catalogo; timeout ABORTED persistito senza deattivazioni; completamento atomico/idempotente |
| L24,L25,L27,L28,L29 (lato auth) | PASS locale | Deduplica canonica, conflitto rollback batch, redazione READ ALL, attore DELETED, redazione secret/troncamento64KiB |
| L01–L35 (end-to-end) | NOT_RUN | Nessun LexO-server/GraphDB; outbox e consegna reale non verificati |
| P01–P08 | NOT_RUN | Performance, fault injection, scanner e restore residui; smoke di riavvio semplice auth PASS |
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
