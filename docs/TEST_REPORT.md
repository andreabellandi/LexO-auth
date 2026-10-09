# Rapporto verifiche — 9 ottobre 2026

Ambiente: macOS arm64, Temurin21.0.12.1, Maven3.10.0, PostgreSQL locale18.6.
Database temporaneo dedicato in /private/tmp, porta55481, accesso solo loopback.
Nessun database condiviso e nessuna risorsa GraphDB utilizzati.
Docker non disponibile: PostgreSQL17/Testcontainers e Compose NON eseguiti su questo host.
La CI è configurata per Testcontainers PostgreSQL17; nessuna esecuzione CI remota è stata avviata.

Verifica: `mvn verify` con JAVA_HOME21 e TEST_DB_URL/TEST_DB_USERNAME espliciti.
Esito: **32 test, 0 errori, 0 fallimenti, 0 saltati**: 16 CoreSecurityTest,
1 OpenApiContractTest, 15 AuthIntegrationIT. JAR standalone prodotto in target.
Report JUnit in target/surefire-reports e target/failsafe-reports; log target/verification.log.
La migrazione V1 è stata eseguita su database vuoto e rivalidata nelle esecuzioni successive.

## Copertura rispetto alla specifica

PASS si riferisce ai casi effettivamente verificati su PostgreSQL18.6, non certifica PostgreSQL17.
PARZIALE indica che solo una parte del criterio originale è presente/eseguita.

| Criteri | Stato | Evidenza/limite |
|---|---|---|
| A01,A02 | PASS locale | 12 tabelle Flyway, bootstrap ripetibile, bootstrap senza HTTP |
| A03,A04,A05 | PARZIALE | Quattro ruoli, username case-insensitive/deleted, delete logica; matrice API completa da estendere |
| A06,A07 | PASS locale | VIEWER negato su users; concorrenti disable, mai zero admin; ultimo admin demote negato |
| A08,A09 | PARZIALE | Credenziali generiche, 5 fallimenti, blocco persistito; restart/multi-istanza non testati |
| A10,A11,A12,A13 | PASS locale | Setup solo pwd+jwt, me negato, challenge monouso, Unicode/hash/cambio/login |
| A14,A15 | PARZIALE | Firma alterata, algoritmoRS512, claim/header12 casi; none/HS256 da aggiungere |
| A16 | PASS locale | JWT firmato ma jti non nel ledger negato |
| A17 | NOT_RUN | Scadenza access reale + refresh da aggiungere |
| A18,A19 | PASS locale | Due refresh concorrenti, replay revoca committata, logout una sessione conserva l'altra |
| A20 | NOT_RUN | Chiamata post-logout su LexO-server fuori perimetro |
| A21 | PARZIALE | Password reset revoca tutte; logout-all/disable HTTP da estendere |
| A22 | NOT_RUN | Endpoint lista revoked non implementato |
| A23–A30 | PARZIALE | URI esatte/fragment, grant atomici/idempotenti, revoca e cambio ruolo live, catalogo inattivo, ALL, admin globale; estendere matrice completa |
| A31 | NOT_RUN | Policy503 implementata; outage DB/restart non testati |
| A32 | PASS locale | Chiave servizio assente e origine browser rifiutate |
| A33 | PARZIALE | Chiave e JWT validi accettati, JWT falsificato testato da unit; test HTTP completo da aggiungere |
| A34,A35,A36 | PARZIALE | Online globale anche VIEWER senza URI e revoca; sequenza completa heartbeat/finestra da estendere |
| A37 | PARZIALE | Users negato ai normali, private RSA esclusa da JWKS; history non implementata |
| A38 | PASS locale | Versione obsoleta rifiutata senza lost update |
| A39 | PARZIALE | CSRF mancante negato, firmato valido accettato; matrice cross-site completa da aggiungere |
| A40 | NOT_RUN | Sync staging non implementata |
| L01–L35 | NOT_RUN | Nessuna modifica a LexO-server; ingest/history auth ancora da implementare |
| P01–P08 | NOT_RUN | Performance, fault injection, scanner e restore residui |
| S01–S14 | NOT_RUN | Test LexO-server fuori perimetro di questo intervento |

Verifiche aggiuntive PASS: API/OpenAPI coerenti senza route non implementate pubblicizzate,
limite32KiB del body, API sconosciuta negata, cookie/CSRF e profilo senza hash in risposta.
LexO-server risultava pulito all'inizio ed è ancora pulito alla verifica finale (`git status --porcelain`).
Non è stata verificata l'integrazione complessiva e non si dichiara DONE secondo §12.5.
